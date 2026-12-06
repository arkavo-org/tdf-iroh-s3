//! The run lease: one deletion run at a time.
//!
//! `sweep-deletions --delete`, `request-deletion` and `release-owner` each
//! take [`LOCK`] before they write anything, and give it back when they're
//! done, so a scheduled sweep and an operator's command never run at once.
//! A dry run writes nothing and takes no lease. Only binaries with this
//! module honor it.
//!
//! The lease is one version of the lock object: created with
//! `If-None-Match: *`, released by deleting exactly that version. A lease
//! past its `expiresAt` (a run that died) is taken over by deleting the
//! version the read that judged it expired returned, then creating afresh:
//! two takers can't both win, and a release never deletes a taker's lease.
//! Every write a leased run makes first checks that the lease is still its
//! own and unexpired ([`Leased`]), so a run that outlives its lease stops
//! before its next write. A write past the lease's half-life renews it
//! first, so a long run keeps it while it keeps writing; only a run that
//! stopped writing (or died) lets it expire.

use anyhow::Context;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::warn;

use crate::creator_catalog::object_from_slice;
use crate::object_store::{ObjectInfo, ObjectStore, VersionInfo};

/// The lock object. Under `deletion-requests/`, which only the deletion
/// commands write; no listing of the requests reads it.
pub const LOCK: &str = "deletion-requests/lock";

/// How long a lease lasts from its last renewal: a write in its second
/// half renews it ([`Leased`]), so only a run that died, or went this long
/// without writing, leaves one to take over.
pub const LEASE_SECS: i64 = 3600;

/// How many times [`Leased::acquire`] creates the lock, taking over an
/// expired lease in between, before it gives up.
const ATTEMPTS: usize = 4;

/// The lock object's body: who holds the lease, and until when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LeaseRecord {
    /// The host and process, as the holder named itself.
    pub holder: String,
    pub command: String,
    pub acquired_at: i64,
    pub expires_at: i64,
}

impl std::fmt::Display for LeaseRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "`{}` by {}, taken at {}, expires at {}",
            self.command, self.holder, self.acquired_at, self.expires_at
        )
    }
}

/// The time in Unix seconds, read at each check.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// What [`Leased::acquire`] got.
pub enum Taken<O> {
    Leased(Leased<O>),
    /// Another run holds an unexpired lease.
    Busy(LeaseRecord),
}

/// A store whose every write first checks that this run still holds the
/// lease, renewing it past its half-life. Reads pass straight through.
pub struct Leased<O> {
    inner: O,
    held: tokio::sync::Mutex<Held>,
    clock: Clock,
}

/// The lease as this run holds it.
struct Held {
    /// The current version's record.
    record: LeaseRecord,
    /// The current version.
    version_id: String,
    /// Every version this run wrote and hasn't deleted, the current one
    /// last: a renewal that couldn't delete the version it replaced leaves
    /// it here, for [`Leased::release`].
    own: Vec<String>,
}

impl<O> Leased<O> {
    fn new(inner: O, record: LeaseRecord, version_id: String, clock: Clock) -> Self {
        Self {
            inner,
            held: tokio::sync::Mutex::new(Held {
                record,
                own: vec![version_id.clone()],
                version_id,
            }),
            clock,
        }
    }
}

impl<O: ObjectStore> Leased<O> {
    /// Take the lease for `command`, or say who holds it.
    pub async fn acquire(
        inner: O,
        holder: &str,
        command: &str,
        clock: Clock,
    ) -> anyhow::Result<Taken<O>> {
        for _ in 0..ATTEMPTS {
            let now = clock();
            let record = LeaseRecord {
                holder: holder.to_string(),
                command: command.to_string(),
                acquired_at: now,
                expires_at: now + LEASE_SECS,
            };
            let body = Bytes::from(serde_json::to_vec(&record)?);
            if let Some(version_id) = inner
                .create_versioned(LOCK, body)
                .await
                .with_context(|| format!("taking {LOCK} failed"))?
            {
                return Ok(Taken::Leased(Leased::new(inner, record, version_id, clock)));
            }
            let Some((body, version_id)) = inner
                .get_versioned(LOCK)
                .await
                .with_context(|| format!("reading {LOCK} failed"))?
            else {
                // Released since: create it again.
                continue;
            };
            let held: LeaseRecord = object_from_slice(&body).with_context(|| {
                format!("{LOCK} unreadable: once no deletion run is going, delete it by hand")
            })?;
            if held == record {
                // This attempt's own create: it was written, but its answer
                // was lost and the client's retry got the 412.
                return Ok(Taken::Leased(Leased::new(inner, record, version_id, clock)));
            }
            if held.expires_at > clock() {
                return Ok(Taken::Busy(held));
            }
            warn!(lease = %held, "Taking over an expired deletion lease");
            inner
                .delete_versions(LOCK, &[version_id])
                .await
                .with_context(|| format!("deleting the expired {LOCK} failed"))?;
        }
        anyhow::bail!("{LOCK} changed hands {ATTEMPTS} times while being taken: try again")
    }

    /// Give the lease back: delete exactly the versions this run wrote.
    /// One taken over since is left alone.
    pub async fn release(self) -> anyhow::Result<()> {
        let held = self.held.into_inner();
        self.inner
            .delete_versions(LOCK, &held.own)
            .await
            .with_context(|| format!("releasing {LOCK} failed"))?;
        Ok(())
    }

    /// `Ok` while the lease is this run's and unexpired; past its
    /// half-life, renewed first. Checks run one at a time.
    async fn check(&self) -> anyhow::Result<()> {
        let mut held = self.held.lock().await;
        let now = (self.clock)();
        anyhow::ensure!(
            now < held.record.expires_at,
            "the deletion lease expired: stopped before the next write"
        );
        match self
            .inner
            .get_versioned(LOCK)
            .await
            .with_context(|| format!("reading {LOCK} failed"))?
        {
            Some((_, id)) if id == held.version_id => {}
            _ => anyhow::bail!(
                "the deletion lease is no longer this run's: stopped before the next write"
            ),
        }
        if held.record.expires_at - now <= LEASE_SECS / 2 {
            self.renew(&mut held, now).await?;
        }
        Ok(())
    }

    /// Write the record again with a fresh expiry, as a new version, then
    /// delete the one it replaced. Called only while the lease is this
    /// run's and unexpired, so no other run writes the lock meanwhile:
    /// a taker deletes only an expired lease, and a run that finds it held
    /// leaves it. The read after the write confirms it.
    async fn renew(&self, held: &mut Held, now: i64) -> anyhow::Result<()> {
        let record = LeaseRecord {
            expires_at: now + LEASE_SECS,
            ..held.record.clone()
        };
        let body = Bytes::from(serde_json::to_vec(&record)?);
        self.inner
            .put(LOCK, body.clone())
            .await
            .with_context(|| format!("renewing {LOCK} failed"))?;
        let version_id = match self
            .inner
            .get_versioned(LOCK)
            .await
            .with_context(|| format!("reading {LOCK} failed"))?
        {
            Some((read, id)) if read == body => id,
            _ => anyhow::bail!(
                "the deletion lease is no longer this run's: stopped before the next write"
            ),
        };
        let replaced = std::mem::replace(&mut held.version_id, version_id.clone());
        held.record = record;
        held.own.push(version_id);
        match self
            .inner
            .delete_versions(LOCK, std::slice::from_ref(&replaced))
            .await
        {
            Ok(_) => held.own.retain(|id| *id != replaced),
            // Left for the release: noncurrent, it holds nothing meanwhile.
            Err(e) => {
                warn!(error = %format!("{e:#}"), "Deleting the renewed lease's old version failed")
            }
        }
        Ok(())
    }
}

impl<O: ObjectStore> ObjectStore for Leased<O> {
    async fn list(&self, prefix: &str) -> anyhow::Result<Vec<ObjectInfo>> {
        self.inner.list(prefix).await
    }

    async fn list_versions(&self, prefix: &str) -> anyhow::Result<Vec<VersionInfo>> {
        self.inner.list_versions(prefix).await
    }

    async fn get(&self, key: &str) -> anyhow::Result<Option<Bytes>> {
        self.inner.get(key).await
    }

    async fn get_versioned(&self, key: &str) -> anyhow::Result<Option<(Bytes, String)>> {
        self.inner.get_versioned(key).await
    }

    async fn head_owner(&self, key: &str) -> anyhow::Result<Option<Option<String>>> {
        self.inner.head_owner(key).await
    }

    async fn put(&self, key: &str, body: Bytes) -> anyhow::Result<()> {
        self.check().await?;
        self.inner.put(key, body).await
    }

    async fn create(&self, key: &str, body: Bytes) -> anyhow::Result<bool> {
        self.check().await?;
        self.inner.create(key, body).await
    }

    async fn create_versioned(&self, key: &str, body: Bytes) -> anyhow::Result<Option<String>> {
        self.check().await?;
        self.inner.create_versioned(key, body).await
    }

    async fn delete_all_versions(&self, key: &str) -> anyhow::Result<usize> {
        self.check().await?;
        self.inner.delete_all_versions(key).await
    }

    async fn delete_versions(&self, key: &str, version_ids: &[String]) -> anyhow::Result<usize> {
        self.check().await?;
        self.inner.delete_versions(key, version_ids).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object_store::mem::MemObjects;
    use std::sync::atomic::{AtomicI64, Ordering::SeqCst};

    const T0: i64 = 1_800_000_000;

    /// A store shared by several runs, and a clock the test moves.
    struct World {
        store: Arc<MemObjects>,
        now: Arc<AtomicI64>,
    }

    /// One run's handle on the shared store.
    struct Shared(Arc<MemObjects>);

    impl ObjectStore for Shared {
        async fn list(&self, prefix: &str) -> anyhow::Result<Vec<ObjectInfo>> {
            self.0.list(prefix).await
        }
        async fn list_versions(&self, prefix: &str) -> anyhow::Result<Vec<VersionInfo>> {
            self.0.list_versions(prefix).await
        }
        async fn get(&self, key: &str) -> anyhow::Result<Option<Bytes>> {
            self.0.get(key).await
        }
        async fn get_versioned(&self, key: &str) -> anyhow::Result<Option<(Bytes, String)>> {
            self.0.get_versioned(key).await
        }
        async fn head_owner(&self, key: &str) -> anyhow::Result<Option<Option<String>>> {
            self.0.head_owner(key).await
        }
        async fn put(&self, key: &str, body: Bytes) -> anyhow::Result<()> {
            self.0.put(key, body).await
        }
        async fn create(&self, key: &str, body: Bytes) -> anyhow::Result<bool> {
            self.0.create(key, body).await
        }
        async fn create_versioned(&self, key: &str, body: Bytes) -> anyhow::Result<Option<String>> {
            self.0.create_versioned(key, body).await
        }
        async fn delete_all_versions(&self, key: &str) -> anyhow::Result<usize> {
            self.0.delete_all_versions(key).await
        }
        async fn delete_versions(
            &self,
            key: &str,
            version_ids: &[String],
        ) -> anyhow::Result<usize> {
            self.0.delete_versions(key, version_ids).await
        }
    }

    impl World {
        fn new() -> Self {
            Self {
                store: Arc::new(MemObjects::default()),
                now: Arc::new(AtomicI64::new(T0)),
            }
        }

        fn clock(&self) -> Clock {
            let now = self.now.clone();
            Arc::new(move || now.load(SeqCst))
        }

        fn advance(&self, secs: i64) {
            self.now.fetch_add(secs, SeqCst);
        }

        async fn take(&self, holder: &str) -> Taken<Shared> {
            Leased::acquire(
                Shared(self.store.clone()),
                holder,
                "sweep-deletions --delete",
                self.clock(),
            )
            .await
            .unwrap()
        }

        async fn leased(&self, holder: &str) -> Leased<Shared> {
            match self.take(holder).await {
                Taken::Leased(l) => l,
                Taken::Busy(held) => panic!("{holder}: busy, held by {held}"),
            }
        }

        async fn busy(&self, holder: &str) -> LeaseRecord {
            match self.take(holder).await {
                Taken::Leased(_) => panic!("{holder}: took a lease that was held"),
                Taken::Busy(held) => held,
            }
        }

        async fn versions(&self) -> usize {
            self.store.list_versions(LOCK).await.unwrap().len()
        }

        async fn holder(&self) -> Option<String> {
            let (body, _) = self.store.get_versioned(LOCK).await.unwrap()?;
            Some(object_from_slice::<LeaseRecord>(&body).unwrap().holder)
        }
    }

    #[tokio::test]
    async fn one_run_at_a_time() {
        let w = World::new();
        let a = w.leased("a").await;
        let held = w.busy("b").await;
        assert_eq!(held.holder, "a");
        assert_eq!(held.command, "sweep-deletions --delete");
        assert_eq!(held.expires_at, T0 + LEASE_SECS);
        a.release().await.unwrap();
        assert_eq!(w.versions().await, 0, "a release leaves nothing behind");
        let b = w.leased("b").await;
        assert_eq!(w.holder().await.as_deref(), Some("b"));
        b.release().await.unwrap();
    }

    #[tokio::test]
    async fn a_lease_is_held_until_it_expires() {
        let w = World::new();
        let _a = w.leased("a").await;
        w.advance(LEASE_SECS - 1);
        w.busy("b").await;
    }

    /// A run that died: its lease is taken over once expired, and it
    /// leaves no version behind to come back as current.
    #[tokio::test]
    async fn an_expired_lease_is_taken_over_and_the_taker_released_cleanly() {
        let w = World::new();
        let dead = w.leased("dead").await;
        w.advance(LEASE_SECS);
        let b = w.leased("b").await;
        assert_eq!(w.holder().await.as_deref(), Some("b"));
        assert_eq!(w.versions().await, 1, "the expired lease's version is gone");
        b.release().await.unwrap();
        assert_eq!(w.versions().await, 0);
        let c = w.leased("c").await;
        c.release().await.unwrap();
        drop(dead);
    }

    /// A run that outlived its lease releases late: the taker's lease
    /// stays.
    #[tokio::test]
    async fn a_late_release_leaves_the_takers_lease() {
        let w = World::new();
        let slow = w.leased("slow").await;
        w.advance(LEASE_SECS);
        let b = w.leased("b").await;
        slow.release().await.unwrap();
        assert_eq!(w.holder().await.as_deref(), Some("b"));
        assert_eq!(w.busy("c").await.holder, "b");
        b.release().await.unwrap();
    }

    /// Two takers judge the same expired lease: one wins, the other sees
    /// the winner's.
    #[tokio::test]
    async fn two_takers_of_an_expired_lease_dont_both_win() {
        let w = World::new();
        let _dead = w.leased("dead").await;
        w.advance(LEASE_SECS);
        // b takes over while c is between reading the expired lease and
        // deleting it. The in-memory store never waits, so b's whole
        // acquire runs to completion inside the hook.
        let store = w.store.clone();
        let clock = w.clock();
        w.store.on_before_delete(LOCK, move |_| {
            let won = futures::executor::block_on(Leased::acquire(
                Shared(store),
                "b",
                "request-deletion",
                clock,
            ))
            .unwrap();
            assert!(matches!(won, Taken::Leased(_)), "b takes it over");
        });
        let held = w.busy("c").await;
        assert_eq!(held.holder, "b");
        assert_eq!(w.holder().await.as_deref(), Some("b"));
        assert_eq!(w.versions().await, 1);
    }

    #[tokio::test]
    async fn a_write_stops_once_the_lease_is_lost() {
        let w = World::new();
        let a = w.leased("a").await;
        a.put("deletion-requests/subjects/u1", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        // Expired: stopped, though no one took it over yet.
        w.advance(LEASE_SECS);
        let err = a
            .put("deletion-requests/subjects/u2", Bytes::from_static(b"{}"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("expired"), "{err:#}");
        // Taken over: stopped too.
        let _b = w.leased("b").await;
        w.now.store(T0, SeqCst);
        for err in [
            a.delete_versions("blobs/x", &["v1".into()])
                .await
                .unwrap_err(),
            a.delete_all_versions("blobs/x").await.unwrap_err(),
            a.create("deletion-requests/subjects/u3", Bytes::new())
                .await
                .unwrap_err(),
        ] {
            assert!(err.to_string().contains("no longer this run's"), "{err:#}");
        }
        assert!(
            w.store
                .get("deletion-requests/subjects/u2")
                .await
                .unwrap()
                .is_none()
                && w.store
                    .get("deletion-requests/subjects/u3")
                    .await
                    .unwrap()
                    .is_none(),
            "nothing written once the lease was lost"
        );
    }

    /// A long run keeps its lease while it writes: a write past the
    /// half-life renews it, and the release still leaves nothing.
    #[tokio::test]
    async fn a_long_run_renews_its_lease() {
        let w = World::new();
        let a = w.leased("a").await;
        for _ in 0..4 {
            w.advance(LEASE_SECS / 2 + 1);
            a.put("deletion-requests/subjects/u1", Bytes::from_static(b"{}"))
                .await
                .unwrap();
            assert_eq!(w.versions().await, 1, "the replaced version is deleted");
        }
        let held = w.busy("b").await;
        assert_eq!((held.holder.as_str(), held.acquired_at), ("a", T0));
        assert_eq!(held.expires_at, w.now.load(SeqCst) + LEASE_SECS);
        a.release().await.unwrap();
        assert_eq!(w.versions().await, 0);
    }

    /// A renewal that can't delete the version it replaced leaves it to
    /// the release.
    #[tokio::test]
    async fn a_release_deletes_a_version_a_renewal_left() {
        use crate::object_store::mem::Op;
        let w = World::new();
        let a = w.leased("a").await;
        w.advance(LEASE_SECS / 2);
        w.store.fail_on(LOCK, Op::Delete);
        a.put("deletion-requests/subjects/u1", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(w.versions().await, 2);
        a.release().await.unwrap();
        assert_eq!(w.versions().await, 0);
    }

    /// The client retried a create that had won, and the retry got the 412:
    /// the lease read back is this attempt's own, not another run's.
    #[tokio::test]
    async fn a_create_whose_answer_was_lost_is_kept() {
        struct LostAnswer(Arc<MemObjects>);
        impl ObjectStore for LostAnswer {
            async fn list(&self, prefix: &str) -> anyhow::Result<Vec<ObjectInfo>> {
                self.0.list(prefix).await
            }
            async fn list_versions(&self, prefix: &str) -> anyhow::Result<Vec<VersionInfo>> {
                self.0.list_versions(prefix).await
            }
            async fn get(&self, key: &str) -> anyhow::Result<Option<Bytes>> {
                self.0.get(key).await
            }
            async fn get_versioned(&self, key: &str) -> anyhow::Result<Option<(Bytes, String)>> {
                self.0.get_versioned(key).await
            }
            async fn head_owner(&self, key: &str) -> anyhow::Result<Option<Option<String>>> {
                self.0.head_owner(key).await
            }
            async fn put(&self, key: &str, body: Bytes) -> anyhow::Result<()> {
                self.0.put(key, body).await
            }
            async fn create(&self, key: &str, body: Bytes) -> anyhow::Result<bool> {
                self.0.create(key, body).await
            }
            async fn create_versioned(
                &self,
                key: &str,
                body: Bytes,
            ) -> anyhow::Result<Option<String>> {
                // Written, then the retry's 412.
                self.0.create_versioned(key, body).await?;
                Ok(None)
            }
            async fn delete_all_versions(&self, key: &str) -> anyhow::Result<usize> {
                self.0.delete_all_versions(key).await
            }
            async fn delete_versions(
                &self,
                key: &str,
                version_ids: &[String],
            ) -> anyhow::Result<usize> {
                self.0.delete_versions(key, version_ids).await
            }
        }
        let w = World::new();
        let taken = Leased::acquire(LostAnswer(w.store.clone()), "a", "release-owner", w.clock())
            .await
            .unwrap();
        let Taken::Leased(a) = taken else {
            panic!("busy against its own lease");
        };
        a.put("deletion-requests/subjects/u1", Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(w.busy("b").await.holder, "a");
        a.release().await.unwrap();
        assert_eq!(w.versions().await, 0);
    }

    #[tokio::test]
    async fn an_unreadable_lock_is_refused_not_taken() {
        let w = World::new();
        w.store.insert(LOCK, "not a lease");
        let err = Leased::acquire(Shared(w.store.clone()), "a", "release-owner", w.clock())
            .await
            .err()
            .expect("refused");
        assert!(err.to_string().contains("unreadable"), "{err:#}");
        assert_eq!(w.versions().await, 1, "left as found");
    }
}
