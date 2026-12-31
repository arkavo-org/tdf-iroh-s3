//! Creator publishing gate and moderation (tdf-iroh-s3#17, #35).
//!
//! - **Publishing.** Whether a subject may publish is decided when it opens
//!   a *publish session* and on `PUT /v2/catalogs/{sub}`
//!   ([`PublishPolicy::publisher`]): by the creator-publishing entitlement
//!   in its CWT (`arkavo_entitlements`, issued by authnz-rs#91), or by the
//!   platform's decision service (`[publishing] decisions`,
//!   `publish_decision`). A session names the publisher's iroh endpoint ID;
//!   the node accepts an iroh push only from an endpoint with a live
//!   session, and only of a hash no other account owns (`ownership`).
//! - **Suspension** (`moderation/suspensions/<subject>`) stops a subject
//!   publishing in every decision mode, and with `hideCatalog` hides its
//!   catalog as a catalog block does. Kept until the platform's suspension
//!   is seen to deny (#35, step 4e).
//! - **Takedown** (`moderation/blocks/<hash>`) blocks a content hash: it is
//!   not pushed, fetched or listed in a catalog, and a blocked catalog
//!   envelope hides the pointer naming it. Stored bytes are kept until an
//!   operator deletes them (`request-deletion --hash`).
//! - **Catalog block** (`moderation/catalog-blocks/<subject>`) hides a
//!   creator's catalog: `GET /v2/catalogs/{sub}` serves no pointer, and
//!   every catalog document the subject owns is refused. The moderation
//!   client is to write one with each suspension (arkavo-rs#93).
//!
//! Each of these JSON objects is its own audit record (who, when, why,
//! report ID), and lifting one marks it lifted rather than deleting it;
//! every change is also appended under `moderation/audit/`. Every node
//! re-reads them periodically, so changes apply without a redeploy.
//!
//! Publish sessions are also written to `moderation/sessions/<endpoint>`,
//! so a push finds its session on any instance, or after a restart, and
//! not only on the one that opened it (tdf-iroh-s3#32). Each record carries
//! a tag keyed from the node's secret key, so only the node can write one a
//! push accepts, not anyone who can write the session store (#46).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::auth::{AuthError, CwtVerifier, VerifiedClaims, VerifyOpts, subject_id_bind};
use crate::authz::{ChainEntity, EntityKind};
use crate::creator_catalog::{Object, object_from_slice};
use crate::entity_chain;
use crate::ownership::{OwnerStore, parse_owner};
use crate::publish_decision::{
    PublishDecider, PublishDecisions, StoredEntity, Verdict, log_shadow, stored_chain,
};

pub const DEFAULT_PUBLISH_ENTITLEMENT: &str =
    "https://patreon.arkavo.com/attr/arkavo-creator/value/publish";

/// The longest publisher token lifetime (`exp - iat`) accepted, in seconds.
/// Every token identity mints for a person lives at most an hour (the
/// passkey CWT and its renewal, OIDC tokens), except its registration
/// token, which lives about 99 years and outlives a deleted account.
pub const MAX_PUBLISHER_TOKEN_SECS: i64 = 3600;

pub(crate) const SUSPENSIONS: &str = "suspensions";
pub(crate) const BLOCKS: &str = "blocks";
/// `moderation/catalog-blocks/<subject>`: a sibling of `blocks/`, because
/// records are listed recursively and would otherwise be read as blocks.
pub(crate) const CATALOG_BLOCKS: &str = "catalog-blocks";
const AUDIT: &str = "audit";
const MAX_REASON_CHARS: usize = 1_000;

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The canonical form used for every subject comparison: `arkavo:<uuid>`
/// and a bare `<uuid>` name the same account.
pub fn canonical_subject(sub: &str) -> &str {
    subject_id_bind(sub)
}

/// Subjects become S3 keys: the viewer's identifier alphabet, no `..`.
pub fn valid_subject(s: &str) -> bool {
    (1..=248).contains(&s.len())
        && s != "."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'@' | b'-'))
}

/// A subject that is canonical itself: valid, and its own canonical form.
/// Every per-subject key the sweep reads strictly must be one: a
/// suspension's, a catalog block's, a deletion request's. A key is written
/// as `canonical_subject(sub)`, so a subject is keyable only when
/// `is_canonical_subject(canonical_subject(sub))`: `arkavo:arkavo:<uuid>`
/// is not (its canonical form `arkavo:<uuid>` isn't canonical), nor is
/// `arkavo:` alone.
pub fn is_canonical_subject(s: &str) -> bool {
    valid_subject(s) && canonical_subject(s) == s
}

pub fn valid_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Suspension {
    /// Canonical subject.
    pub subject: String,
    pub reason: String,
    #[serde(default)]
    pub report_id: Option<String>,
    /// Also hide the subject's catalog, as a [`CatalogBlock`] does.
    #[serde(default)]
    pub hide_catalog: bool,
    pub by: String,
    pub at: i64,
    #[serde(default)]
    pub lifted_by: Option<String>,
    #[serde(default)]
    pub lifted_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    /// Lower-case hex BLAKE3 hash.
    pub hash: String,
    pub reason: String,
    #[serde(default)]
    pub report_id: Option<String>,
    /// The owner the moderator named, canonical, when it matched the
    /// recording's owner record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Whether the block was checked against the owner record; absent on a
    /// block placed without `owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_check: Option<OwnerCheck>,
    pub by: String,
    pub at: i64,
    #[serde(default)]
    pub lifted_by: Option<String>,
    #[serde(default)]
    pub lifted_at: Option<i64>,
}

/// How a block's `owner` was checked (`PUT /moderation/blocks/{hash}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OwnerCheck {
    /// The owner record names the subject the moderator gave.
    Passed,
    /// The moderator sent `"owner": null`: blocked without the check.
    Skipped,
}

/// A blocked creator catalog: the v2 pointer and every catalog document the
/// subject owns are refused (tdf-iroh-s3#35). Written by the moderation
/// client when it suspends the creator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogBlock {
    /// Canonical subject.
    pub subject: String,
    pub reason: String,
    #[serde(default)]
    pub report_id: Option<String>,
    pub by: String,
    pub at: i64,
    #[serde(default)]
    pub lifted_by: Option<String>,
    #[serde(default)]
    pub lifted_at: Option<i64>,
}

/// Who pushed a blob, recorded at ingest so a suspension can be traced to
/// content.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobOwner {
    pub hash: String,
    pub subject: String,
    pub endpoint_id: String,
    pub at: i64,
}

/// Durable storage for moderation records. `S3Client` in production.
pub trait ModerationStore: Send + Sync + 'static {
    fn list_records(&self, kind: &str) -> impl Future<Output = anyhow::Result<Vec<Bytes>>> + Send;
    fn put_record(
        &self,
        kind: &str,
        key: &str,
        body: Bytes,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

impl ModerationStore for crate::store::s3::S3Client {
    async fn list_records(&self, kind: &str) -> anyhow::Result<Vec<Bytes>> {
        self.list_moderation_records(kind).await
    }

    async fn put_record(&self, kind: &str, key: &str, body: Bytes) -> anyhow::Result<()> {
        self.put_moderation_record(kind, key, body).await
    }
}

/// Where the gate looks up a session it does not hold: the records
/// `POST /publish/sessions` wrote. Object-safe, so the gate needs no type
/// parameter.
pub trait SessionStore: Send + Sync + 'static {
    fn get_session<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<Bytes>>> + Send + 'a>>;
}

impl SessionStore for crate::store::s3::S3Client {
    fn get_session<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<Bytes>>> + Send + 'a>> {
        Box::pin(self.get_moderation_record(SESSIONS, endpoint))
    }
}

/// `moderation/sessions/<endpoint>`.
const SESSIONS: &str = "sessions";

/// How long a push waits for the session store, or for its recording's
/// owner record (an owner lookup permit included), before it is refused.
const SESSION_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Session lookups at once, for pushes whose session this gate doesn't hold.
/// A push that finds them all busy is refused: a peer with no session must
/// not be able to make the node send S3 a request per push.
const SESSION_LOOKUPS: usize = 16;

/// Owner lookups at once. Every push the other checks accept sends S3 one
/// owner read; a push that finds them all busy waits for one, within the
/// same [`SESSION_LOOKUP_TIMEOUT`] as its read. Kept apart from
/// [`SESSION_LOOKUPS`], so pushes with no session can't hold the permits a
/// publisher's push needs.
const OWNER_LOOKUPS: usize = 16;

/// How long an endpoint whose lookup found no live session is refused
/// without asking the store again.
const SESSION_MISS_TTL: Duration = Duration::from_secs(10);

/// Most endpoints remembered as misses; past it the oldest are dropped.
const SESSION_MISSES: usize = 4096;

/// A stored publish session. `expiresAt` is Unix seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionRecord {
    endpoint_id: String,
    subject: String,
    expires_at: i64,
    /// The person the session was decided for, by `sub` alone.
    /// Present only when the decision service permitted the session, which
    /// is what lets it push in `pdp` (tdf-iroh-s3#44). Absent on records
    /// written before #35, when decisions are local, and when the decision
    /// service denied or wasn't asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain: Option<Vec<StoredEntity>>,
}

/// What `moderation/sessions/<endpoint>` holds: a [`SessionRecord`] as the
/// exact bytes that were tagged, the tag and the ID of its key. The tag is
/// checked over those bytes before the record is parsed, so nothing is
/// re-serialized to verify it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRecord<'a> {
    kid: String,
    #[serde(borrow)]
    record: &'a serde_json::value::RawValue,
    /// Hex keyed BLAKE3 of `record`.
    tag: String,
}

/// Derives the session record key from the node's secret key.
const RECORD_KEY_CONTEXT: &str = "tdf-iroh-s3 2026-11-01 publish-session record tag v1";

/// The key that tags stored session records (tdf-iroh-s3#46). It is
/// derived from the node's secret key, which every instance loads from the
/// same SSM parameter and which is never written to the session store, so
/// write access to the store cannot make a session a push accepts.
struct RecordKey {
    key: [u8; 32],
    /// The first 8 bytes of the key's BLAKE3 hash, in hex: tells a record
    /// tagged by another key from a forged one.
    kid: String,
}

impl RecordKey {
    fn derive(secret: &iroh::SecretKey) -> Self {
        let key = blake3::derive_key(RECORD_KEY_CONTEXT, &secret.to_bytes());
        let kid = hex::encode(&blake3::hash(&key).as_bytes()[..8]);
        Self { key, kid }
    }

    fn tag(&self, record: &[u8]) -> blake3::Hash {
        blake3::keyed_hash(&self.key, record)
    }
}

/// The in-memory view every gate reads: active suspensions and blocks.
/// Reads are synchronous so the iroh event loop can check them per request.
#[derive(Default)]
pub struct Moderation {
    suspensions: RwLock<HashMap<String, Suspension>>,
    blocks: RwLock<HashMap<String, Block>>,
    catalog_blocks: RwLock<HashMap<String, CatalogBlock>>,
}

impl Moderation {
    /// The active suspension for `subject`, if any.
    pub fn suspension(&self, subject: &str) -> Option<Suspension> {
        self.suspensions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(canonical_subject(subject))
            .cloned()
    }

    pub fn is_suspended(&self, subject: &str) -> bool {
        self.suspension(subject).is_some()
    }

    pub fn is_blocked(&self, hash_hex: &str) -> bool {
        self.blocks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&hash_hex.to_ascii_lowercase())
    }

    /// Whether `subject`'s catalog and catalog documents are refused: a
    /// catalog block, or a suspension with `hideCatalog`.
    pub fn catalog_hidden(&self, subject: &str) -> bool {
        let subject = canonical_subject(subject);
        self.catalog_blocks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(subject)
            || self.suspension(subject).is_some_and(|s| s.hide_catalog)
    }

    pub fn active_catalog_blocks(&self) -> Vec<CatalogBlock> {
        let mut v: Vec<_> = self
            .catalog_blocks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        v.sort_by(|a, b| a.subject.cmp(&b.subject));
        v
    }

    pub fn active_suspensions(&self) -> Vec<Suspension> {
        let mut v: Vec<_> = self
            .suspensions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        v.sort_by(|a, b| a.subject.cmp(&b.subject));
        v
    }

    pub fn active_blocks(&self) -> Vec<Block> {
        let mut v: Vec<_> = self
            .blocks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        v.sort_by(|a, b| a.hash.cmp(&b.hash));
        v
    }

    /// Block a hash in memory only (integration tests).
    #[doc(hidden)]
    pub fn block_for_test(&self, hash_hex: &str) {
        self.apply_block(Block {
            hash: hash_hex.to_ascii_lowercase(),
            reason: "test".into(),
            report_id: None,
            owner: None,
            owner_check: None,
            by: "test".into(),
            at: now_secs(),
            lifted_by: None,
            lifted_at: None,
        });
    }

    /// Suspend a subject in memory only (tests).
    #[doc(hidden)]
    pub fn suspend_for_test(&self, subject: &str, hide_catalog: bool) {
        self.apply_suspension(Suspension {
            subject: canonical_subject(subject).to_string(),
            reason: "test".into(),
            report_id: None,
            hide_catalog,
            by: "test".into(),
            at: now_secs(),
            lifted_by: None,
            lifted_at: None,
        });
    }

    fn apply_suspension(&self, s: Suspension) {
        let mut m = self.suspensions.write().unwrap_or_else(|e| e.into_inner());
        if s.lifted_at.is_some() {
            m.remove(&s.subject);
        } else {
            m.insert(s.subject.clone(), s);
        }
    }

    /// Block a subject's catalog in memory only (tests).
    #[doc(hidden)]
    pub fn block_catalog_for_test(&self, subject: &str) {
        self.apply_catalog_block(CatalogBlock {
            subject: canonical_subject(subject).to_string(),
            reason: "test".into(),
            report_id: None,
            by: "test".into(),
            at: now_secs(),
            lifted_by: None,
            lifted_at: None,
        });
    }

    fn apply_catalog_block(&self, b: CatalogBlock) {
        let mut m = self
            .catalog_blocks
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if b.lifted_at.is_some() {
            m.remove(&b.subject);
        } else {
            m.insert(b.subject.clone(), b);
        }
    }

    fn apply_block(&self, b: Block) {
        let mut m = self.blocks.write().unwrap_or_else(|e| e.into_inner());
        if b.lifted_at.is_some() {
            m.remove(&b.hash);
        } else {
            m.insert(b.hash.clone(), b);
        }
    }

    /// Replace the view with what the store holds. On error the previous
    /// view is kept, so a storage blip never lifts a suspension.
    pub async fn reload<S: ModerationStore>(&self, store: &S) -> anyhow::Result<()> {
        let mut suspensions = HashMap::new();
        for raw in store.list_records(SUSPENSIONS).await? {
            match object_from_slice::<Suspension>(&raw) {
                Ok(s) if s.lifted_at.is_none() => {
                    suspensions.insert(s.subject.clone(), s);
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "Skipping unreadable suspension record"),
            }
        }
        let mut blocks = HashMap::new();
        for raw in store.list_records(BLOCKS).await? {
            match object_from_slice::<Block>(&raw) {
                Ok(b) if b.lifted_at.is_none() => {
                    blocks.insert(b.hash.clone(), b);
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "Skipping unreadable block record"),
            }
        }
        let mut catalog_blocks = HashMap::new();
        for raw in store.list_records(CATALOG_BLOCKS).await? {
            match object_from_slice::<CatalogBlock>(&raw) {
                Ok(b) if b.lifted_at.is_none() => {
                    catalog_blocks.insert(b.subject.clone(), b);
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "Skipping unreadable catalog block record"),
            }
        }
        *self.suspensions.write().unwrap_or_else(|e| e.into_inner()) = suspensions;
        *self.blocks.write().unwrap_or_else(|e| e.into_inner()) = blocks;
        *self
            .catalog_blocks
            .write()
            .unwrap_or_else(|e| e.into_inner()) = catalog_blocks;
        Ok(())
    }

    /// Re-read the store every `every`, keeping nodes in step with changes
    /// another node made.
    pub fn spawn_refresh<S: ModerationStore>(self: &Arc<Self>, store: Arc<S>, every: Duration) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tick.tick().await;
                if let Err(e) = this.reload(store.as_ref()).await {
                    warn!(error = %e, "Moderation refresh failed; keeping the last view");
                }
            }
        });
    }
}

struct Session {
    subject: String,
    expires: Instant,
    chain: Option<Vec<StoredEntity>>,
}

/// A live session: its subject, and the chain it stores (the person's `sub`
/// alone).
type HeldSession = (String, Option<Vec<StoredEntity>>);

/// Which iroh endpoints may push, and for whom. Sessions are held in memory
/// and, with a session store, read back from it on a miss: another instance
/// (during a replacement) or this one before a restart may have opened it.
pub struct PublishGate {
    pub moderation: Arc<Moderation>,
    sessions: Mutex<HashMap<EndpointId, Session>>,
    connections: Mutex<HashMap<u64, EndpointId>>,
    store: Option<Arc<dyn SessionStore>>,
    lookups: tokio::sync::Semaphore,
    owner_lookups: tokio::sync::Semaphore,
    /// Endpoints whose last lookup found no live session, and when.
    misses: Mutex<HashMap<EndpointId, Instant>>,
    decider: Arc<PublishDecider>,
    /// The longest a session read back from the store is held: a record's
    /// `expiresAt` never extends it past what opening one grants.
    session_ttl: Duration,
    /// Tags session records; set from the endpoint's key once it is bound.
    /// Until then no record is stored or accepted.
    record_key: OnceLock<RecordKey>,
    /// Who owns each recording. `None` skips the owner check.
    owners: Option<Arc<dyn OwnerStore>>,
}

/// Why a push was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PushRefusal {
    NoSession,
    Suspended,
    Blocked,
    /// Another account owns the recording.
    OwnedByAnother,
    /// The recording's owner record couldn't be read in time, or parsed.
    OwnerUnknown,
}

impl PublishGate {
    pub fn new(moderation: Arc<Moderation>) -> Self {
        Self {
            moderation,
            sessions: Mutex::new(HashMap::new()),
            connections: Mutex::new(HashMap::new()),
            store: None,
            lookups: tokio::sync::Semaphore::new(SESSION_LOOKUPS),
            owner_lookups: tokio::sync::Semaphore::new(OWNER_LOOKUPS),
            misses: Mutex::new(HashMap::new()),
            decider: Arc::new(PublishDecider::default()),
            session_ttl: Duration::from_secs(
                crate::config::PublishingConfig::default().session_ttl_secs,
            ),
            record_key: OnceLock::new(),
            owners: None,
        }
    }

    /// Key session records with the node's secret key (tdf-iroh-s3#46). The
    /// node calls this as soon as its endpoint is bound, before it accepts a
    /// connection or the HTTP API starts. Only the first call counts.
    pub fn set_session_key(&self, secret: &iroh::SecretKey) {
        let _ = self.record_key.set(RecordKey::derive(secret));
    }

    /// The bytes to store for `record`, or `None` before the key is set.
    fn seal(&self, record: &SessionRecord) -> Option<Bytes> {
        let raw = serde_json::value::to_raw_value(record).expect("session record serializes");
        self.seal_raw(&raw)
    }

    fn seal_raw(&self, record: &serde_json::value::RawValue) -> Option<Bytes> {
        let key = self.record_key.get()?;
        let sealed = SealedRecord {
            kid: key.kid.clone(),
            record,
            tag: key.tag(record.get().as_bytes()).to_hex().to_string(),
        };
        Some(Bytes::from(
            serde_json::to_vec(&sealed).expect("sealed record serializes"),
        ))
    }

    /// The record in `body` if its tag is this node's, else `None`. A
    /// refusal logs the endpoint only: the record's contents are untrusted.
    fn unseal(&self, endpoint: &EndpointId, body: &[u8]) -> Option<SessionRecord> {
        let Some(key) = self.record_key.get() else {
            warn!(%endpoint, "No session record key yet; stored session refused");
            return None;
        };
        let Ok(sealed) = object_from_slice::<SealedRecord>(body) else {
            warn!(%endpoint, "Session record unreadable or untagged; refused");
            return None;
        };
        if sealed.kid != key.kid {
            warn!(%endpoint, "Session record tagged by another key; refused");
            return None;
        }
        // `blake3::Hash` compares in constant time.
        match blake3::Hash::from_hex(sealed.tag.as_bytes()) {
            Ok(tag) if tag == key.tag(sealed.record.get().as_bytes()) => {}
            _ => {
                warn!(%endpoint, "Session record fails its tag; refused");
                return None;
            }
        }
        serde_json::from_str(sealed.record.get())
            .inspect_err(|e| warn!(%endpoint, error = %e, "Unreadable session record"))
            .ok()
    }

    /// Cap sessions read back from the store at `ttl`, the TTL sessions are
    /// opened with.
    pub fn with_session_ttl(mut self, ttl: Duration) -> Self {
        self.session_ttl = ttl;
        self
    }

    /// Decide pushes with `decider` as well (tdf-iroh-s3#35).
    pub fn with_decider(mut self, decider: Arc<PublishDecider>) -> Self {
        self.decider = decider;
        self
    }

    /// Look up sessions this gate does not hold in `store`.
    pub fn with_session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Refuse a push of a recording another account owns, as `store`'s
    /// owner records say.
    pub fn with_owner_store(mut self, store: Arc<dyn OwnerStore>) -> Self {
        self.owners = Some(store);
        self
    }

    pub fn open_session(&self, endpoint: EndpointId, subject: &str, ttl: Duration) -> Instant {
        self.open_session_with_chain(endpoint, subject, ttl, None)
    }

    /// Open a session that keeps `chain`: the person it was decided for, by
    /// `sub` alone.
    pub fn open_session_with_chain(
        &self,
        endpoint: EndpointId,
        subject: &str,
        ttl: Duration,
        chain: Option<Vec<StoredEntity>>,
    ) -> Instant {
        let expires = Instant::now() + ttl;
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        s.retain(|_, v| v.expires > now);
        s.insert(
            endpoint,
            Session {
                subject: canonical_subject(subject).to_string(),
                expires,
                chain,
            },
        );
        expires
    }

    pub fn connected(&self, connection_id: u64, endpoint: Option<EndpointId>) {
        if let Some(e) = endpoint {
            self.connections
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(connection_id, e);
        }
    }

    pub fn closed(&self, connection_id: u64) {
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&connection_id);
    }

    /// The live session's subject and stored chain for `endpoint` held in
    /// memory.
    fn held_session(&self, endpoint: &EndpointId) -> Option<HeldSession> {
        let s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        s.get(endpoint)
            .filter(|session| session.expires > Instant::now())
            .map(|session| (session.subject.clone(), session.chain.clone()))
    }

    /// The live session for `endpoint` in the session store, kept in memory
    /// once found. A store that fails or does not answer in time refuses the
    /// push, as no session would. An endpoint that just missed, or a push
    /// that finds every lookup busy, is refused without asking the store.
    async fn stored_session(&self, endpoint: &EndpointId) -> Option<HeldSession> {
        let store = self.store.as_ref()?;
        if self.recently_missed(endpoint) {
            return None;
        }
        let Ok(_permit) = self.lookups.try_acquire() else {
            warn!(%endpoint, "Session lookups busy; push refused");
            return None;
        };
        let found = self.look_up(store.as_ref(), endpoint).await;
        if found.is_none() {
            self.missed(*endpoint);
        }
        found
    }

    fn recently_missed(&self, endpoint: &EndpointId) -> bool {
        self.misses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint)
            .is_some_and(|at| at.elapsed() < SESSION_MISS_TTL)
    }

    fn missed(&self, endpoint: EndpointId) {
        let mut misses = self.misses.lock().unwrap_or_else(|e| e.into_inner());
        if misses.len() >= SESSION_MISSES {
            misses.retain(|_, at| at.elapsed() < SESSION_MISS_TTL);
        }
        if misses.len() >= SESSION_MISSES
            && let Some(oldest) = misses.iter().min_by_key(|(_, at)| **at).map(|(e, _)| *e)
        {
            misses.remove(&oldest);
        }
        misses.insert(endpoint, Instant::now());
    }

    async fn look_up(
        &self,
        store: &dyn SessionStore,
        endpoint: &EndpointId,
    ) -> Option<HeldSession> {
        let key = endpoint.to_string();
        let body = match tokio::time::timeout(SESSION_LOOKUP_TIMEOUT, store.get_session(&key)).await
        {
            Ok(Ok(body)) => body?,
            Ok(Err(e)) => {
                warn!(%endpoint, error = %e, "Session lookup failed");
                return None;
            }
            Err(_) => {
                warn!(%endpoint, "Session lookup timed out");
                return None;
            }
        };
        let record = self.unseal(endpoint, &body)?;
        let left = record.expires_at - now_secs();
        if record.endpoint_id != key || left <= 0 {
            return None;
        }
        info!(%endpoint, sub = %record.subject, "Publish session found in the session store");
        self.open_session_with_chain(
            *endpoint,
            &record.subject,
            Duration::from_secs(left as u64).min(self.session_ttl),
            record.chain.clone(),
        );
        Some((canonical_subject(&record.subject).to_string(), record.chain))
    }

    /// The subject a push on `connection_id` is accepted for, or why not.
    pub async fn authorize_push(
        &self,
        connection_id: u64,
        hash_hex: &str,
    ) -> Result<(String, EndpointId), PushRefusal> {
        let endpoint = self
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&connection_id)
            .copied()
            .ok_or(PushRefusal::NoSession)?;
        let (subject, chain) = match self.held_session(&endpoint) {
            Some(held) => held,
            None => self
                .stored_session(&endpoint)
                .await
                .ok_or(PushRefusal::NoSession)?,
        };
        if self.moderation.is_suspended(&subject) {
            return Err(PushRefusal::Suspended);
        }
        if self.moderation.is_blocked(hash_hex) {
            return Err(PushRefusal::Blocked);
        }
        self.decided_session(&subject, chain.as_deref())?;
        self.owner_allows(&subject, hash_hex).await?;
        Ok((subject, endpoint))
    }

    /// Whether `subject` may push `hash_hex`: not when another account owns
    /// it. An unowned recording may be pushed (ingest then claims it). The
    /// push waits for an owner lookup permit, then reads the owner record,
    /// both within one [`SESSION_LOOKUP_TIMEOUT`]. A record that can't be
    /// read in that time, or parsed, refuses the push. Checked last, so a
    /// push refused otherwise costs no read; skipped without an owner store.
    async fn owner_allows(&self, subject: &str, hash_hex: &str) -> Result<(), PushRefusal> {
        let Some(owners) = self.owners.as_ref() else {
            return Ok(());
        };
        // One budget for the permit wait and the read together.
        let deadline = tokio::time::Instant::now() + SESSION_LOOKUP_TIMEOUT;
        let Ok(Ok(_permit)) = tokio::time::timeout_at(deadline, self.owner_lookups.acquire()).await
        else {
            warn!(%subject, hash = %hash_hex, "Owner lookups busy until the timeout; push refused");
            return Err(PushRefusal::OwnerUnknown);
        };
        let body = match tokio::time::timeout_at(deadline, owners.get_owner(hash_hex)).await {
            Ok(Ok(Some(body))) => body,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => {
                warn!(%subject, hash = %hash_hex, error = format!("{e:#}"), "Owner lookup failed; push refused");
                return Err(PushRefusal::OwnerUnknown);
            }
            Err(_) => {
                warn!(%subject, hash = %hash_hex, "Owner lookup timed out; push refused");
                return Err(PushRefusal::OwnerUnknown);
            }
        };
        let owner = parse_owner(hash_hex, &body).map_err(|e| {
            warn!(%subject, hash = %hash_hex, error = format!("{e:#}"), "Owner record unreadable; push refused");
            PushRefusal::OwnerUnknown
        })?;
        if canonical_subject(&owner.subject) != canonical_subject(subject) {
            warn!(%subject, hash = %hash_hex, owner = %owner.subject, "Recording owned by another account; push refused");
            return Err(PushRefusal::OwnedByAnother);
        }
        Ok(())
    }

    /// The block route's owner check: whether `hash`'s owner record names
    /// `owner`. Never says which account it does name.
    async fn block_owner(&self, hash: &str, owner: &str) -> Result<(), (StatusCode, &'static str)> {
        let Some(owners) = self.owners.as_ref() else {
            return Err((StatusCode::CONFLICT, "recording has no owner"));
        };
        let body = match tokio::time::timeout(SESSION_LOOKUP_TIMEOUT, owners.get_owner(hash)).await
        {
            Ok(Ok(Some(body))) => body,
            Ok(Ok(None)) => return Err((StatusCode::CONFLICT, "recording has no owner")),
            Ok(Err(e)) => {
                warn!(%hash, error = format!("{e:#}"), "Owner lookup failed; block refused");
                return Err((StatusCode::BAD_GATEWAY, "storage unavailable"));
            }
            Err(_) => {
                warn!(%hash, "Owner lookup timed out; block refused");
                return Err((StatusCode::BAD_GATEWAY, "storage unavailable"));
            }
        };
        let record = parse_owner(hash, &body).map_err(|e| {
            warn!(%hash, error = format!("{e:#}"), "Owner record unreadable; block refused");
            (StatusCode::BAD_GATEWAY, "storage unavailable")
        })?;
        if canonical_subject(&record.subject) != canonical_subject(owner) {
            warn!(%hash, named = %owner, owner = %record.subject, "Block refused: recording belongs to another account");
            return Err((StatusCode::CONFLICT, "recording belongs to another account"));
        }
        Ok(())
    }

    /// A push is decided by its session (tdf-iroh-s3#44): the decision
    /// service is not asked again. In `pdp` it permitted the session when it
    /// opened, and that holds until the session expires, at most
    /// `session_ttl_secs` later. So a suspension made at the platform stops
    /// pushes from the next session; a local one stops them at once. Only a
    /// session the decision service permitted stores a chain, and its person
    /// is the session's subject.
    fn decided_session(
        &self,
        subject: &str,
        chain: Option<&[StoredEntity]>,
    ) -> Result<(), PushRefusal> {
        if self.decider.mode() != PublishDecisions::Pdp {
            return Ok(());
        }
        let Some(chain) = chain else {
            // Opened before decisions were asked, or by a node that decided
            // locally: the decision service never permitted it.
            warn!(%subject, "Session has no stored chain; push refused");
            return Err(PushRefusal::NoSession);
        };
        let person = chain
            .iter()
            .find(|e| e.kind == EntityKind::Subject)
            .and_then(|e| e.claims.get("sub"))
            .and_then(serde_json::Value::as_str);
        if person.is_none_or(|p| canonical_subject(p) != canonical_subject(subject)) {
            warn!(%subject, "Session's stored chain is not its subject's; push refused");
            return Err(PushRefusal::NoSession);
        }
        Ok(())
    }
}

/// Publishing and operator settings the HTTP layer needs.
pub struct PublishPolicy {
    /// Required in `arkavo_entitlements`; `None` turns the check off.
    pub entitlement: Option<String>,
    /// Required `aud` on publisher tokens; `None` turns the check off.
    pub audience: Option<String>,
    pub session_ttl: Duration,
    /// Service clients allowed to use the operator API.
    pub operator_client_ids: HashSet<String>,
    /// Who decides whether a subject may publish (tdf-iroh-s3#35).
    pub decider: Arc<PublishDecider>,
}

impl PublishPolicy {
    /// Verify a publisher token and check the entitlement and suspension.
    /// Every refusal is logged, with the token's subject once it verifies.
    pub async fn publisher(
        &self,
        verifier: &CwtVerifier,
        moderation: &Moderation,
        headers: &HeaderMap,
    ) -> Result<VerifiedClaims, (StatusCode, &'static str)> {
        self.publisher_with_chain(verifier, moderation, headers)
            .await
            .map(|(claims, _)| claims)
    }

    /// [`publisher`](Self::publisher), also returning the entity chain the
    /// decision service was asked with (`None` when decisions are local).
    pub async fn publisher_with_chain(
        &self,
        verifier: &CwtVerifier,
        moderation: &Moderation,
        headers: &HeaderMap,
    ) -> Result<(VerifiedClaims, Option<Vec<ChainEntity>>), (StatusCode, &'static str)> {
        let refuse = |status: StatusCode, reason: &'static str| {
            warn!(%status, reason, "Publisher refused");
            (status, reason)
        };
        let token = bearer(headers)
            .ok_or_else(|| refuse(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let claims = verifier
            .verify_with(
                token,
                now_secs(),
                VerifyOpts {
                    expected_aud: self.audience.as_deref(),
                    max_lifetime: Some(MAX_PUBLISHER_TOKEN_SECS),
                },
            )
            .await
            .map_err(|e| {
                let status = match e {
                    AuthError::KeySet(_) => StatusCode::BAD_GATEWAY,
                    _ => StatusCode::UNAUTHORIZED,
                };
                warn!(%status, error = %e, "Publisher refused: invalid token");
                (status, "invalid token")
            })?;
        let refuse = |status: StatusCode, reason: &'static str| {
            // For a refused session opening, the only line that names the
            // account, which support needs. Never its entitlements: they name
            // campaigns and tiers.
            warn!(sub = %claims.sub, %status, reason, "Publisher refused");
            (status, reason)
        };
        if claims.sub.starts_with("client:") {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "service tokens cannot publish",
            ));
        }
        // Kept in every mode until the platform's suspension constraint is
        // live (tdf-iroh-s3#35, step 4e). In `shadow` it is part of the local
        // answer, so a suspended subject's decision is logged too.
        let suspended = moderation.is_suspended(&claims.sub);
        if suspended && self.decider.mode() != PublishDecisions::Shadow {
            return Err(refuse(StatusCode::FORBIDDEN, "publishing suspended"));
        }
        let local = match &self.entitlement {
            _ if suspended => Err((StatusCode::FORBIDDEN, "publishing suspended")),
            Some(want) if !claims.arkavo_entitlements.iter().any(|x| x == want) => {
                Err((StatusCode::FORBIDDEN, "publishing entitlement required"))
            }
            _ => Ok(()),
        };
        match self.decider.mode() {
            PublishDecisions::Local => {
                local.map_err(|(status, reason)| refuse(status, reason))?;
                Ok((claims, None))
            }
            PublishDecisions::Shadow => {
                // A device token that fails here only means the shadow
                // decision can't be asked: the local answer is enforced.
                let chain = self.chain(verifier, headers, &claims, token).await;
                let verdict = match &chain {
                    Ok(chain) => self.decider.ask(chain).await,
                    Err((_, reason)) => {
                        warn!(reason, "Publish decision shadow: chain refused");
                        Verdict::Unavailable
                    }
                };
                log_shadow("publisher", local.is_ok(), verdict);
                local.map_err(|(status, reason)| refuse(status, reason))?;
                // Only a session the decision service permitted keeps its
                // chain: after a switch to `pdp`, the only kind a push takes.
                let chain = chain.ok().filter(|_| verdict == Verdict::Permit);
                Ok((claims, chain))
            }
            PublishDecisions::Pdp => {
                let chain = self
                    .chain(verifier, headers, &claims, token)
                    .await
                    .map_err(|(status, reason)| refuse(status, reason))?;
                match self.decider.ask(&chain).await {
                    Verdict::Permit => Ok((claims, Some(chain))),
                    Verdict::Deny => Err(refuse(StatusCode::FORBIDDEN, "publishing not permitted")),
                    Verdict::Unavailable => Err(refuse(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "decision service unavailable",
                    )),
                }
            }
        }
    }

    /// The verified entity chain for a publish decision: the person, each
    /// `X-Entity-Token` device bound to it, and this node's environment.
    async fn chain(
        &self,
        verifier: &CwtVerifier,
        headers: &HeaderMap,
        claims: &VerifiedClaims,
        token: &str,
    ) -> Result<Vec<ChainEntity>, (StatusCode, &'static str)> {
        let devices = entity_chain::entity_tokens(headers);
        let environment = self.decider.environment();
        entity_chain::check_devices(devices.len())?;
        let mut chain = vec![entity_chain::subject_entity(claims, Some(token))];
        chain.extend(
            entity_chain::verified_devices(verifier, &devices, &claims.sub, now_secs()).await?,
        );
        if let Some(env) = environment {
            chain.push(entity_chain::environment_entity(env));
        }
        Ok(chain)
    }

    /// Verify an operator: a service CWT (`sub = client:<id>`, role
    /// `service-account`, `aud` naming the client) on the allowlist.
    pub async fn operator(
        &self,
        verifier: &CwtVerifier,
        headers: &HeaderMap,
    ) -> Result<String, (StatusCode, &'static str)> {
        if self.operator_client_ids.is_empty() {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "operator API not configured",
            ));
        }
        let token = bearer(headers).ok_or((StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let claims = verifier
            .verify(token, now_secs())
            .await
            .map_err(|e| match e {
                AuthError::KeySet(_) => (StatusCode::BAD_GATEWAY, "invalid token"),
                _ => (StatusCode::UNAUTHORIZED, "invalid token"),
            })?;
        let client = claims
            .sub
            .strip_prefix("client:")
            .filter(|c| !c.is_empty())
            .ok_or((StatusCode::FORBIDDEN, "operator token required"))?;
        let service = claims
            .arkavo_roles
            .as_ref()
            .is_some_and(|r| r.iter().any(|x| x == "service-account"));
        if !service || !claims.aud.contains(client) {
            return Err((StatusCode::FORBIDDEN, "operator token required"));
        }
        if !self.operator_client_ids.contains(client) {
            return Err((StatusCode::FORBIDDEN, "not an operator"));
        }
        Ok(format!("client:{client}"))
    }
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

pub struct ModerationApi<S: ModerationStore> {
    pub store: Arc<S>,
    pub verifier: Arc<CwtVerifier>,
    pub gate: Arc<PublishGate>,
    pub policy: Arc<PublishPolicy>,
}

type ApiResult<T> = Result<T, (StatusCode, Json<serde_json::Value>)>;

fn fail((status, msg): (StatusCode, &'static str)) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": msg })))
}

pub fn router<S: ModerationStore>(state: Arc<ModerationApi<S>>) -> Router {
    Router::new()
        .route("/publish/sessions", post(open_session::<S>))
        .route("/moderation/suspensions", get(list_suspensions::<S>))
        .route(
            "/moderation/suspensions/{subject}",
            put(suspend::<S>).delete(lift_suspension::<S>),
        )
        .route("/moderation/blocks", get(list_blocks::<S>))
        .route("/moderation/blocks/catalogs", get(list_catalog_blocks::<S>))
        .route(
            "/moderation/blocks/catalogs/{subject}",
            put(block_catalog::<S>).delete(lift_catalog_block::<S>),
        )
        .route(
            "/moderation/blocks/{hash}",
            put(block::<S>).delete(lift_block::<S>),
        )
        .with_state(state)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionRequest {
    endpoint_id: String,
    /// Unix seconds when the client signed; within [`SESSION_SKEW_SECS`].
    timestamp: i64,
    /// Hex Ed25519 signature by the endpoint's secret key over
    /// [`session_message`]: proof that the caller holds the endpoint.
    signature: String,
}

/// How far a session signature's timestamp may be from the node's clock.
pub const SESSION_SKEW_SECS: i64 = 300;

/// The bytes a publisher signs with its iroh endpoint key to open a
/// session. Binding the bearer token (by BLAKE3 hash) means a captured
/// signature cannot be replayed with another subject's token, and the
/// timestamp bounds replay with the same one.
pub fn session_message(endpoint: &EndpointId, bearer_token: &str, timestamp: i64) -> Vec<u8> {
    format!(
        "tdf-iroh-s3 publish-session v1\n{endpoint}\n{}\n{timestamp}",
        blake3::hash(bearer_token.as_bytes()).to_hex()
    )
    .into_bytes()
}

fn verify_possession(
    endpoint: &EndpointId,
    bearer_token: &str,
    timestamp: i64,
    signature_hex: &str,
) -> Result<(), (StatusCode, &'static str)> {
    if (now_secs() - timestamp).abs() > SESSION_SKEW_SECS {
        return Err((StatusCode::BAD_REQUEST, "timestamp out of range"));
    }
    let bytes: [u8; 64] = hex::decode(signature_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or((StatusCode::BAD_REQUEST, "invalid signature"))?;
    let signature = iroh_base::Signature::from_bytes(&bytes);
    endpoint
        .verify(
            &session_message(endpoint, bearer_token, timestamp),
            &signature,
        )
        .map_err(|_| (StatusCode::FORBIDDEN, "signature does not match endpointId"))
}

async fn open_session<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    headers: HeaderMap,
    Json(Object(body)): Json<Object<SessionRequest>>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let (claims, chain) = s
        .policy
        .publisher_with_chain(&s.verifier, &s.gate.moderation, &headers)
        .await
        .map_err(fail)?;
    let chain = chain.as_deref().map(stored_chain);
    let refuse = |(status, reason): (StatusCode, &'static str)| {
        warn!(sub = %claims.sub, %status, reason, "Publish session refused");
        fail((status, reason))
    };
    let endpoint = EndpointId::from_str(body.endpoint_id.trim())
        .map_err(|_| refuse((StatusCode::BAD_REQUEST, "invalid endpointId")))?;
    let token = bearer(&headers).unwrap_or_default();
    verify_possession(&endpoint, token, body.timestamp, &body.signature).map_err(refuse)?;
    let expires_at = now_secs() + s.policy.session_ttl.as_secs() as i64;
    // Stored, tagged by the node (#46), so that any instance finds it
    // (#32). Without it the session still works on this instance.
    let record = SessionRecord {
        endpoint_id: endpoint.to_string(),
        subject: claims.sub.clone(),
        expires_at,
        chain: chain.clone(),
    };
    match s.gate.seal(&record) {
        Some(body) => {
            if let Err(e) = s
                .store
                .put_record(SESSIONS, &record.endpoint_id, body)
                .await
            {
                warn!(sub = %claims.sub, %endpoint, error = %e, "Publish session not stored; it holds on this instance only");
            }
        }
        None => {
            warn!(sub = %claims.sub, %endpoint, "No session record key; publish session holds on this instance only");
        }
    }
    s.gate
        .open_session_with_chain(endpoint, &claims.sub, s.policy.session_ttl, chain);
    info!(sub = %claims.sub, %endpoint, "Publish session opened");
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "endpointId": endpoint.to_string(),
            "subject": canonical_subject(&claims.sub),
            "expiresAt": expires_at,
        })),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActionRequest {
    reason: String,
    #[serde(default)]
    report_id: Option<String>,
    #[serde(default)]
    hide_catalog: bool,
    /// Blocks only. Absent: `None`; `null`: `Some(None)`, the unchecked
    /// path; a subject: `Some(Some(_))`, checked against the owner record.
    #[serde(default, deserialize_with = "present")]
    owner: Option<Option<String>>,
}

/// A key that is present, `null` included: `Some` of its value.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

fn no_owner(body: &ActionRequest) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if body.owner.is_some() {
        return Err(fail((StatusCode::BAD_REQUEST, "owner applies to blocks")));
    }
    Ok(())
}

fn checked_reason(r: &str) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    let r = r.trim();
    if r.is_empty() || r.chars().count() > MAX_REASON_CHARS {
        return Err(fail((
            StatusCode::BAD_REQUEST,
            "reason is required (≤ 1000 characters)",
        )));
    }
    Ok(r.to_string())
}

fn checked_report_id(
    r: Option<String>,
) -> Result<Option<String>, (StatusCode, Json<serde_json::Value>)> {
    match r {
        Some(id) if !valid_subject(&id) => Err(fail((StatusCode::BAD_REQUEST, "invalid reportId"))),
        other => Ok(other),
    }
}

async fn persist<S: ModerationStore, T: Serialize>(
    store: &S,
    kind: &str,
    key: &str,
    record: &T,
) -> ApiResult<()> {
    let body = serde_json::to_vec(record).expect("record serializes");
    store
        .put_record(kind, key, Bytes::from(body))
        .await
        .map_err(|e| {
            warn!(%kind, %key, error = %e, "Moderation write failed");
            fail((StatusCode::BAD_GATEWAY, "storage unavailable"))
        })
}

/// Append an immutable audit event under `moderation/audit/<kind>/<key>/`.
/// Current-state objects are overwritten on each change; these are not, so
/// every suspend, block and lift stays on record.
async fn audit<S: ModerationStore, T: Serialize>(
    store: &S,
    action: &str,
    kind: &str,
    key: &str,
    record: &T,
) -> ApiResult<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let event = serde_json::json!({ "action": action, "record": record });
    persist(store, AUDIT, &format!("{kind}/{key}/{nanos:020}"), &event).await
}

async fn list_suspensions<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Suspension>>> {
    s.policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    Ok(Json(s.gate.moderation.active_suspensions()))
}

async fn suspend<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    Json(Object(body)): Json<Object<ActionRequest>>,
) -> ApiResult<Json<Suspension>> {
    let by = s
        .policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    // Stored under its canonical form, which must be canonical itself, as
    // the sweep's strict read requires of the key.
    let subject = canonical_subject(&subject).to_string();
    if !is_canonical_subject(&subject) {
        return Err(fail((StatusCode::BAD_REQUEST, "invalid subject")));
    }
    no_owner(&body)?;
    let record = Suspension {
        subject: subject.clone(),
        reason: checked_reason(&body.reason)?,
        report_id: checked_report_id(body.report_id)?,
        hide_catalog: body.hide_catalog,
        by,
        at: now_secs(),
        lifted_by: None,
        lifted_at: None,
    };
    audit(s.store.as_ref(), "suspend", SUSPENSIONS, &subject, &record).await?;
    persist(s.store.as_ref(), SUSPENSIONS, &subject, &record).await?;
    s.gate.moderation.apply_suspension(record.clone());
    info!(audit = "suspend", %subject, by = %record.by, report = ?record.report_id, hide = record.hide_catalog, "Creator suspended");
    Ok(Json(record))
}

async fn lift_suspension<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    Path(subject): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Suspension>> {
    let by = s
        .policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    let mut record = s
        .gate
        .moderation
        .suspension(&subject)
        .ok_or_else(|| fail((StatusCode::NOT_FOUND, "no active suspension")))?;
    record.lifted_by = Some(by);
    record.lifted_at = Some(now_secs());
    audit(
        s.store.as_ref(),
        "lift_suspension",
        SUSPENSIONS,
        &record.subject,
        &record,
    )
    .await?;
    persist(s.store.as_ref(), SUSPENSIONS, &record.subject, &record).await?;
    s.gate.moderation.apply_suspension(record.clone());
    info!(audit = "lift_suspension", subject = %record.subject, by = ?record.lifted_by, "Suspension lifted");
    Ok(Json(record))
}

async fn list_blocks<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<Block>>> {
    s.policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    Ok(Json(s.gate.moderation.active_blocks()))
}

async fn block<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    Path(hash): Path<String>,
    headers: HeaderMap,
    Json(Object(body)): Json<Object<ActionRequest>>,
) -> ApiResult<Json<Block>> {
    let by = s
        .policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    if !valid_hash(&hash) {
        return Err(fail((StatusCode::BAD_REQUEST, "hash must be 64 hex chars")));
    }
    if body.hide_catalog {
        return Err(fail((
            StatusCode::BAD_REQUEST,
            "hideCatalog applies to suspensions",
        )));
    }
    let hash = hash.to_ascii_lowercase();
    let reason = checked_reason(&body.reason)?;
    let report_id = checked_report_id(body.report_id)?;
    let (owner, owner_check) = match body.owner {
        None => (None, None),
        Some(None) => (None, Some(OwnerCheck::Skipped)),
        Some(Some(owner)) => {
            if !valid_subject(&owner) {
                return Err(fail((StatusCode::BAD_REQUEST, "invalid owner")));
            }
            s.gate.block_owner(&hash, &owner).await.map_err(fail)?;
            let owner = canonical_subject(&owner).to_string();
            (Some(owner), Some(OwnerCheck::Passed))
        }
    };
    let record = Block {
        hash: hash.clone(),
        reason,
        report_id,
        owner,
        owner_check,
        by,
        at: now_secs(),
        lifted_by: None,
        lifted_at: None,
    };
    audit(s.store.as_ref(), "block", BLOCKS, &hash, &record).await?;
    persist(s.store.as_ref(), BLOCKS, &hash, &record).await?;
    s.gate.moderation.apply_block(record.clone());
    info!(audit = "block", %hash, by = %record.by, report = ?record.report_id, owner = ?record.owner, owner_check = ?record.owner_check, "Content blocked");
    Ok(Json(record))
}

async fn lift_block<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    Path(hash): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Block>> {
    let by = s
        .policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    let hash = hash.to_ascii_lowercase();
    let mut record = s
        .gate
        .moderation
        .active_blocks()
        .into_iter()
        .find(|b| b.hash == hash)
        .ok_or_else(|| fail((StatusCode::NOT_FOUND, "no active block")))?;
    record.lifted_by = Some(by);
    record.lifted_at = Some(now_secs());
    audit(s.store.as_ref(), "lift_block", BLOCKS, &hash, &record).await?;
    persist(s.store.as_ref(), BLOCKS, &hash, &record).await?;
    s.gate.moderation.apply_block(record.clone());
    info!(audit = "lift_block", %hash, by = ?record.lifted_by, "Block lifted");
    Ok(Json(record))
}

async fn list_catalog_blocks<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<CatalogBlock>>> {
    s.policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    Ok(Json(s.gate.moderation.active_catalog_blocks()))
}

async fn block_catalog<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    Json(Object(body)): Json<Object<ActionRequest>>,
) -> ApiResult<Json<CatalogBlock>> {
    let by = s
        .policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    // Stored under its canonical form, which must be canonical itself, as
    // the sweep's strict read requires of the key.
    let subject = canonical_subject(&subject).to_string();
    if !is_canonical_subject(&subject) {
        return Err(fail((StatusCode::BAD_REQUEST, "invalid subject")));
    }
    no_owner(&body)?;
    if body.hide_catalog {
        return Err(fail((
            StatusCode::BAD_REQUEST,
            "hideCatalog applies to suspensions",
        )));
    }
    let record = CatalogBlock {
        subject: subject.clone(),
        reason: checked_reason(&body.reason)?,
        report_id: checked_report_id(body.report_id)?,
        by,
        at: now_secs(),
        lifted_by: None,
        lifted_at: None,
    };
    audit(
        s.store.as_ref(),
        "block_catalog",
        CATALOG_BLOCKS,
        &subject,
        &record,
    )
    .await?;
    persist(s.store.as_ref(), CATALOG_BLOCKS, &subject, &record).await?;
    s.gate.moderation.apply_catalog_block(record.clone());
    info!(audit = "block_catalog", %subject, by = %record.by, report = ?record.report_id, "Creator catalog blocked");
    Ok(Json(record))
}

async fn lift_catalog_block<S: ModerationStore>(
    State(s): State<Arc<ModerationApi<S>>>,
    Path(subject): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<CatalogBlock>> {
    let by = s
        .policy
        .operator(&s.verifier, &headers)
        .await
        .map_err(fail)?;
    let subject = canonical_subject(&subject).to_string();
    let mut record = s
        .gate
        .moderation
        .active_catalog_blocks()
        .into_iter()
        .find(|b| b.subject == subject)
        .ok_or_else(|| fail((StatusCode::NOT_FOUND, "no active catalog block")))?;
    record.lifted_by = Some(by);
    record.lifted_at = Some(now_secs());
    audit(
        s.store.as_ref(),
        "lift_catalog_block",
        CATALOG_BLOCKS,
        &subject,
        &record,
    )
    .await?;
    persist(s.store.as_ref(), CATALOG_BLOCKS, &subject, &record).await?;
    s.gate.moderation.apply_catalog_block(record.clone());
    info!(audit = "lift_catalog_block", %subject, by = ?record.lifted_by, "Catalog block lifted");
    Ok(Json(record))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Moderation records keyed by `kind/key`.
    #[derive(Default)]
    pub struct MemModeration {
        pub records: Mutex<HashMap<String, Bytes>>,
        pub fail: Mutex<bool>,
        /// Session lookups served.
        pub session_gets: std::sync::atomic::AtomicUsize,
    }

    impl ModerationStore for MemModeration {
        async fn list_records(&self, kind: &str) -> anyhow::Result<Vec<Bytes>> {
            anyhow::ensure!(!*self.fail.lock().unwrap(), "down");
            let prefix = format!("{kind}/");
            Ok(self
                .records
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(_, v)| v.clone())
                .collect())
        }

        async fn put_record(&self, kind: &str, key: &str, body: Bytes) -> anyhow::Result<()> {
            anyhow::ensure!(!*self.fail.lock().unwrap(), "down");
            self.records
                .lock()
                .unwrap()
                .insert(format!("{kind}/{key}"), body);
            Ok(())
        }
    }

    impl SessionStore for MemModeration {
        fn get_session<'a>(
            &'a self,
            endpoint: &'a str,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<Bytes>>> + Send + 'a>> {
            Box::pin(async move {
                self.session_gets
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                anyhow::ensure!(!*self.fail.lock().unwrap(), "down");
                Ok(self
                    .records
                    .lock()
                    .unwrap()
                    .get(&format!("{SESSIONS}/{endpoint}"))
                    .cloned())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MemModeration;
    use super::*;
    use crate::auth::test_support::{keypair, mint_map};
    use crate::ownership::test_support::MemOwners;
    use axum::body::Body;
    use axum::http::Request;
    use ciborium::value::Value;
    use tower::ServiceExt;

    const KID: &[u8] = b"kid-1";
    const ISS: &str = "https://identity.arkavo.net";

    fn token(sub: &str, aud: &str, entitlements: &[&str], roles: &[&str]) -> String {
        token_for(sub, aud, entitlements, roles, 600)
    }

    /// An entitled creator's token living one second over
    /// [`MAX_PUBLISHER_TOKEN_SECS`], as identity's registration token does
    /// (by about 99 years).
    fn long_lived(sub: &str) -> String {
        token_for(
            sub,
            "arkavo",
            &[DEFAULT_PUBLISH_ENTITLEMENT],
            &[],
            MAX_PUBLISHER_TOKEN_SECS + 1,
        )
    }

    fn token_for(
        sub: &str,
        aud: &str,
        entitlements: &[&str],
        roles: &[&str],
        lifetime: i64,
    ) -> String {
        let (sk, _) = keypair();
        let now = now_secs();
        let text = |s: &str| Value::Text(s.into());
        let list = |v: &[&str]| Value::Array(v.iter().map(|s| text(s)).collect());
        mint_map(
            &sk,
            KID,
            vec![
                (Value::Integer(1.into()), text(ISS)),
                (Value::Integer(2.into()), text(sub)),
                (Value::Integer(3.into()), text(aud)),
                (
                    Value::Integer(4.into()),
                    Value::Integer((now + lifetime).into()),
                ),
                (Value::Integer(6.into()), Value::Integer(now.into())),
                (
                    Value::Integer(7.into()),
                    Value::Bytes(sub.as_bytes().to_vec()),
                ),
                (text("arkavo_entitlements"), list(entitlements)),
                (text("arkavo_roles"), list(roles)),
            ],
        )
    }

    fn creator(sub: &str) -> String {
        token(sub, "arkavo", &[DEFAULT_PUBLISH_ENTITLEMENT], &[])
    }

    fn operator() -> String {
        token("client:moderation", "moderation", &[], &["service-account"])
    }

    struct Harness {
        app: Router,
        store: Arc<MemModeration>,
        gate: Arc<PublishGate>,
    }

    fn harness() -> Harness {
        harness_with(Default::default())
    }

    fn harness_with(decider: Arc<PublishDecider>) -> Harness {
        harness_from(decider, None)
    }

    /// [`harness`], with `owners` as the gate's owner store.
    fn harness_owned(owners: &Arc<MemOwners>) -> Harness {
        harness_from(Default::default(), Some(owners))
    }

    fn harness_from(decider: Arc<PublishDecider>, owners: Option<&Arc<MemOwners>>) -> Harness {
        let (_, vk) = keypair();
        let store = Arc::new(MemModeration::default());
        let mut gate =
            PublishGate::new(Arc::new(Moderation::default())).with_decider(Arc::clone(&decider));
        if let Some(owners) = owners {
            gate = gate.with_owner_store(Arc::clone(owners) as Arc<dyn OwnerStore>);
        }
        let gate = Arc::new(gate);
        gate.set_session_key(&node_key());
        let api = Arc::new(ModerationApi {
            store: store.clone(),
            verifier: Arc::new(CwtVerifier::with_static_keys(vec![(KID.to_vec(), vk)])),
            gate: gate.clone(),
            policy: Arc::new(PublishPolicy {
                entitlement: Some(DEFAULT_PUBLISH_ENTITLEMENT.into()),
                audience: Some("arkavo".into()),
                session_ttl: Duration::from_secs(600),
                operator_client_ids: HashSet::from(["moderation".to_string()]),
                decider,
            }),
        });
        Harness {
            app: router(api),
            store,
            gate,
        }
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        bearer: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        call_with(app, method, uri, bearer, &[], body).await
    }

    async fn call_with(
        app: &Router,
        method: &str,
        uri: &str,
        bearer: &str,
        headers: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"));
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let body = body.map_or(Body::empty(), |b| Body::from(b.to_string()));
        let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn key() -> iroh::SecretKey {
        use std::sync::atomic::{AtomicU8, Ordering};
        static SEED: AtomicU8 = AtomicU8::new(1);
        iroh::SecretKey::from_bytes(&[SEED.fetch_add(1, Ordering::Relaxed); 32])
    }

    fn endpoint() -> EndpointId {
        key().public()
    }

    /// The secret key of the node every test instance shares, as instances
    /// share the one in SSM.
    fn node_key() -> iroh::SecretKey {
        iroh::SecretKey::from_bytes(&[0xee; 32])
    }

    /// `record` as the node stores it: tagged by `gate`'s key.
    fn sealed(gate: &PublishGate, record: &serde_json::Value) -> Bytes {
        gate.seal_raw(&serde_json::value::to_raw_value(record).unwrap())
            .expect("gate has a session key")
    }

    /// The session record stored for `ep`, checked against `gate`'s key.
    fn stored(h: &Harness, ep: &EndpointId) -> SessionRecord {
        let raw = h.store.records.lock().unwrap()[&format!("sessions/{ep}")].clone();
        h.gate.unseal(ep, &raw).expect("record tagged by the node")
    }

    /// A session request signed by `sk` for `bearer`.
    fn signed(sk: &iroh::SecretKey, bearer: &str) -> Option<serde_json::Value> {
        let ep = sk.public();
        let ts = now_secs();
        let sig = sk.sign(&session_message(&ep, bearer, ts));
        Some(serde_json::json!({
            "endpointId": ep.to_string(),
            "timestamp": ts,
            "signature": hex::encode(sig.to_bytes()),
        }))
    }

    #[tokio::test]
    async fn an_entitled_creator_opens_a_session_and_may_push() {
        let h = harness();
        let sk = key();
        let ep = sk.public();
        let tok = creator("arkavo:u1");
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["subject"], "u1");
        h.gate.connected(7, Some(ep));
        let (sub, got) = h.gate.authorize_push(7, &"a".repeat(64)).await.unwrap();
        assert_eq!((sub.as_str(), got), ("u1", ep));
        // Another connection without a session is refused.
        h.gate.connected(8, Some(endpoint()));
        assert_eq!(
            h.gate.authorize_push(8, &"a".repeat(64)).await,
            Err(PushRefusal::NoSession)
        );
        assert_eq!(
            h.gate.authorize_push(9, &"a".repeat(64)).await,
            Err(PushRefusal::NoSession)
        );
    }

    /// Another instance's gate: the same moderation view and session store,
    /// none of this gate's sessions.
    fn other_instance(h: &Harness) -> PublishGate {
        let gate = PublishGate::new(Arc::clone(&h.gate.moderation))
            .with_session_store(Arc::clone(&h.store) as Arc<dyn SessionStore>);
        gate.set_session_key(&node_key());
        gate
    }

    #[tokio::test]
    async fn a_session_is_stored_and_another_instance_accepts_its_push() {
        let h = harness();
        let sk = key();
        let ep = sk.public();
        let tok = creator("arkavo:u1");
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let stored = stored(&h, &ep);
        assert_eq!(stored.endpoint_id, ep.to_string());
        assert_eq!(stored.subject, "arkavo:u1");
        assert_eq!(stored.expires_at, body["expiresAt"].as_i64().unwrap());

        // The push lands on an instance that never saw the session (#32).
        let other = other_instance(&h);
        other.connected(1, Some(ep));
        let (sub, got) = other.authorize_push(1, &"a".repeat(64)).await.unwrap();
        assert_eq!((sub.as_str(), got), ("u1", ep));
        // Found once, it is held: the store is no longer needed.
        *h.store.fail.lock().unwrap() = true;
        assert!(other.authorize_push(1, &"a".repeat(64)).await.is_ok());
    }

    #[tokio::test]
    async fn a_stored_session_is_refused_when_expired_foreign_unreadable_or_unreachable() {
        let h = harness();
        let ep = endpoint();
        let put = |record: serde_json::Value| {
            h.store
                .records
                .lock()
                .unwrap()
                .insert(format!("sessions/{ep}"), sealed(&h.gate, &record));
        };
        let other = other_instance(&h);
        other.connected(1, Some(ep));
        // Each step asks the store afresh, past the miss a step leaves.
        let refused = || async {
            other.misses.lock().unwrap().clear();
            other.authorize_push(1, &"a".repeat(64)).await
        };

        assert_eq!(refused().await, Err(PushRefusal::NoSession), "no record");
        put(
            serde_json::json!({"endpointId": ep.to_string(), "subject": "u1", "expiresAt": now_secs() - 1}),
        );
        assert_eq!(refused().await, Err(PushRefusal::NoSession), "expired");
        put(
            serde_json::json!({"endpointId": endpoint().to_string(), "subject": "u1", "expiresAt": now_secs() + 60}),
        );
        assert_eq!(
            refused().await,
            Err(PushRefusal::NoSession),
            "another endpoint's"
        );
        h.store
            .records
            .lock()
            .unwrap()
            .insert(format!("sessions/{ep}"), Bytes::from_static(b"{"));
        assert_eq!(refused().await, Err(PushRefusal::NoSession), "unreadable");
        put(serde_json::json!({"endpointId": ep.to_string()}));
        assert_eq!(
            refused().await,
            Err(PushRefusal::NoSession),
            "tagged but no session"
        );

        put(
            serde_json::json!({"endpointId": ep.to_string(), "subject": "u1", "expiresAt": now_secs() + 60}),
        );
        *h.store.fail.lock().unwrap() = true;
        assert_eq!(refused().await, Err(PushRefusal::NoSession), "store down");
        *h.store.fail.lock().unwrap() = false;
        assert!(refused().await.is_ok());

        // A gate without a session store never looks.
        h.gate.connected(2, Some(ep));
        assert_eq!(
            h.gate.authorize_push(2, &"a".repeat(64)).await,
            Err(PushRefusal::NoSession)
        );
    }

    #[tokio::test]
    async fn pdp_pushes_need_a_stored_chain_whose_person_is_the_session_subject() {
        let (h, _) = deciding(PublishDecisions::Pdp);
        let ep = endpoint();
        let other = other_instance(&h).with_decider(Arc::clone(&h.gate.decider));
        other.connected(1, Some(ep));
        let push = |chain: serde_json::Value| {
            let record = serde_json::json!({
                "endpointId": ep.to_string(),
                "subject": "u1",
                "expiresAt": now_secs() + 60,
                "chain": chain,
            });
            h.store
                .records
                .lock()
                .unwrap()
                .insert(format!("sessions/{ep}"), sealed(&h.gate, &record));
            other.misses.lock().unwrap().clear();
            other.sessions.lock().unwrap().clear();
            other.authorize_push(1, "a")
        };

        for (chain, why) in [
            (serde_json::json!([]), "empty"),
            (
                serde_json::json!([{ "kind": "device", "claims": { "sub": "u1" } }]),
                "no person",
            ),
            (
                serde_json::json!([{ "kind": "subject", "claims": { "sub": "arkavo:u2" } }]),
                "another person's",
            ),
        ] {
            assert_eq!(push(chain).await, Err(PushRefusal::NoSession), "{why}");
        }
        let own = serde_json::json!([{ "kind": "subject", "claims": { "sub": "arkavo:u1" } }]);
        assert!(push(own).await.is_ok());
    }

    #[tokio::test]
    async fn a_stored_session_is_held_no_longer_than_sessions_are_opened_for() {
        let h = harness();
        let ep = endpoint();
        let record = serde_json::json!({
            "endpointId": ep.to_string(),
            "subject": "u1",
            "expiresAt": now_secs() + 86_400,
        });
        h.store
            .records
            .lock()
            .unwrap()
            .insert(format!("sessions/{ep}"), sealed(&h.gate, &record));
        let other = other_instance(&h).with_session_ttl(Duration::from_secs(60));
        other.connected(1, Some(ep));
        assert!(other.authorize_push(1, &"a".repeat(64)).await.is_ok());
        let expires = other.sessions.lock().unwrap()[&ep].expires;
        assert!(expires <= Instant::now() + Duration::from_secs(60));
    }

    /// Write access to the session store is not enough to make a session
    /// (tdf-iroh-s3#46): a record counts only with this node's tag over its
    /// exact bytes, and a refusal is remembered like any other miss.
    #[tokio::test]
    async fn a_stored_session_counts_only_with_the_nodes_tag() {
        let h = harness();
        let ep = endpoint();
        let record = serde_json::json!({
            "endpointId": ep.to_string(),
            "subject": "u1",
            "expiresAt": now_secs() + 60,
            "chain": [{ "kind": "subject", "claims": { "sub": "arkavo:u1" } }],
        });
        let good = sealed(&h.gate, &record);
        let other = other_instance(&h);
        other.connected(1, Some(ep));
        let push = |body: Bytes| {
            h.store
                .records
                .lock()
                .unwrap()
                .insert(format!("sessions/{ep}"), body);
            other.misses.lock().unwrap().clear();
            other.sessions.lock().unwrap().clear();
            other.authorize_push(1, "a")
        };
        // `body` with the first `from` replaced by `to`, every other byte kept.
        let swap = |body: &Bytes, from: &str, to: &str| {
            let text = std::str::from_utf8(body).unwrap();
            assert!(text.contains(from), "{from} not in {text}");
            Bytes::from(text.replacen(from, to, 1))
        };
        let forger = PublishGate::new(Arc::new(Moderation::default()));
        forger.set_session_key(&key());
        let forged = sealed(&forger, &record);
        let node_kid = &other.record_key.get().unwrap().kid;
        let forger_kid = &forger.record_key.get().unwrap().kid;
        let tag = serde_json::from_slice::<serde_json::Value>(&good).unwrap()["tag"]
            .as_str()
            .unwrap()
            .to_string();
        let expires = record["expiresAt"].to_string();

        assert!(push(good.clone()).await.is_ok(), "tagged by the node");
        for (body, why) in [
            (Bytes::from(record.to_string()), "untagged, as before #46"),
            (
                swap(&good, r#""subject":"u1""#, r#""subject":"u2""#),
                "subject edited",
            ),
            (
                swap(
                    &good,
                    &format!(r#""expiresAt":{expires}"#),
                    &format!(r#""expiresAt":{}"#, now_secs() + 600),
                ),
                "expiry edited",
            ),
            (
                swap(&good, r#""sub":"arkavo:u1""#, r#""sub":"arkavo:u2""#),
                "chain edited",
            ),
            (swap(&good, &tag, &"00".repeat(32)), "tag replaced"),
            (forged.clone(), "another key's"),
            (
                swap(&forged, forger_kid, node_kid),
                "another key's under this kid",
            ),
        ] {
            assert_eq!(push(body).await, Err(PushRefusal::NoSession), "{why}");
            assert!(other.recently_missed(&ep), "{why}: remembered as a miss");
        }

        // A gate whose key isn't set yet accepts no stored record.
        let keyless = PublishGate::new(Arc::clone(&h.gate.moderation))
            .with_session_store(Arc::clone(&h.store) as Arc<dyn SessionStore>);
        h.store
            .records
            .lock()
            .unwrap()
            .insert(format!("sessions/{ep}"), good);
        keyless.connected(1, Some(ep));
        assert_eq!(
            keyless.authorize_push(1, "a").await,
            Err(PushRefusal::NoSession)
        );
    }

    #[tokio::test]
    async fn a_missing_session_is_looked_up_once_then_refused_from_memory() {
        use std::sync::atomic::Ordering;
        let h = harness();
        let other = other_instance(&h);
        let ep = endpoint();
        other.connected(1, Some(ep));
        for _ in 0..5 {
            assert_eq!(
                other.authorize_push(1, &"a".repeat(64)).await,
                Err(PushRefusal::NoSession)
            );
        }
        assert_eq!(h.store.session_gets.load(Ordering::Relaxed), 1);

        // With every lookup busy, a push is refused without one.
        let _all = other
            .lookups
            .try_acquire_many(SESSION_LOOKUPS as u32)
            .unwrap();
        other.connected(2, Some(endpoint()));
        assert_eq!(
            other.authorize_push(2, &"a".repeat(64)).await,
            Err(PushRefusal::NoSession)
        );
        assert_eq!(h.store.session_gets.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn misses_are_bounded() {
        let gate = PublishGate::new(Arc::new(Moderation::default()));
        for i in 0..SESSION_MISSES as u32 + 10 {
            let mut seed = [0xa5; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            gate.missed(iroh::SecretKey::from_bytes(&seed).public());
        }
        assert_eq!(gate.misses.lock().unwrap().len(), SESSION_MISSES);
    }

    #[tokio::test]
    async fn a_stored_session_still_honours_suspensions() {
        let h = harness();
        let sk = key();
        let tok = creator("u1");
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED);
        h.gate.moderation.suspend_for_test("u1", false);
        let other = other_instance(&h);
        other.connected(1, Some(sk.public()));
        assert_eq!(
            other.authorize_push(1, &"a".repeat(64)).await,
            Err(PushRefusal::Suspended)
        );
    }

    #[tokio::test]
    async fn a_session_the_store_refuses_still_holds_on_this_instance() {
        let h = harness();
        let sk = key();
        let tok = creator("u1");
        *h.store.fail.lock().unwrap() = true;
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED);
        h.gate.connected(1, Some(sk.public()));
        assert!(h.gate.authorize_push(1, &"a".repeat(64)).await.is_ok());
    }

    /// The session's account, as the token names it.
    const OWNER_UUID: &str = "6f0c2a4e-9b1d-4c3e-8f7a-2d5b6e1c0a93";

    /// A hash pushed in the owner tests.
    fn owned_hash() -> String {
        "b".repeat(64)
    }

    /// The owner record ingest would write for `hash`, naming `subject`.
    fn owner_record(hash: &str, subject: &str) -> Bytes {
        Bytes::from(
            serde_json::to_vec(&BlobOwner {
                hash: hash.to_string(),
                subject: subject.to_string(),
                endpoint_id: endpoint().to_string(),
                at: 1,
            })
            .unwrap(),
        )
    }

    /// A gate holding a session for `arkavo:<uuid>` on connection 1, with
    /// `owners` as its owner store when given.
    fn owner_gate(owners: Option<&Arc<MemOwners>>) -> PublishGate {
        let mut gate = PublishGate::new(Arc::new(Moderation::default()));
        if let Some(owners) = owners {
            gate = gate.with_owner_store(Arc::clone(owners) as Arc<dyn OwnerStore>);
        }
        let ep = endpoint();
        gate.open_session(
            ep,
            &format!("arkavo:{OWNER_UUID}"),
            Duration::from_secs(600),
        );
        gate.connected(1, Some(ep));
        gate
    }

    fn seed_owner(owners: &MemOwners, hash: &str, body: Bytes) {
        owners
            .records
            .lock()
            .unwrap()
            .insert(hash.to_string(), body);
    }

    #[tokio::test]
    async fn a_push_of_another_accounts_recording_is_refused() {
        let owners = Arc::new(MemOwners::default());
        let hash = owned_hash();
        seed_owner(&owners, &hash, owner_record(&hash, "u2"));
        let gate = owner_gate(Some(&owners));
        assert_eq!(
            gate.authorize_push(1, &hash).await,
            Err(PushRefusal::OwnedByAnother)
        );
    }

    #[tokio::test]
    async fn the_owner_may_push_again() {
        let hash = owned_hash();
        // The record names the account canonically, as ingest writes it, or
        // with the token's prefix: both are the session's account.
        for named in [OWNER_UUID.to_string(), format!("arkavo:{OWNER_UUID}")] {
            let owners = Arc::new(MemOwners::default());
            seed_owner(&owners, &hash, owner_record(&hash, &named));
            let gate = owner_gate(Some(&owners));
            let (sub, _) = gate.authorize_push(1, &hash).await.expect(&named);
            assert_eq!(sub, OWNER_UUID);
        }
    }

    #[tokio::test]
    async fn an_unowned_recording_may_be_pushed() {
        let owners = Arc::new(MemOwners::default());
        let gate = owner_gate(Some(&owners));
        let (sub, _) = gate.authorize_push(1, &owned_hash()).await.unwrap();
        assert_eq!(sub, OWNER_UUID);
    }

    #[tokio::test]
    async fn an_unreadable_owner_refuses_the_push() {
        use std::sync::atomic::Ordering;
        let hash = owned_hash();

        let down = Arc::new(MemOwners::default());
        down.down.store(true, Ordering::Relaxed);
        let gate = owner_gate(Some(&down));
        assert_eq!(
            gate.authorize_push(1, &hash).await,
            Err(PushRefusal::OwnerUnknown),
            "store down"
        );

        for (body, why) in [
            (Bytes::from_static(b"not json"), "garbage"),
            (owner_record(&"c".repeat(64), "u2"), "names another hash"),
            (owner_record(&hash, "a/b"), "invalid subject"),
        ] {
            let owners = Arc::new(MemOwners::default());
            seed_owner(&owners, &hash, body);
            let gate = owner_gate(Some(&owners));
            assert_eq!(
                gate.authorize_push(1, &hash).await,
                Err(PushRefusal::OwnerUnknown),
                "{why}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_owner_lookup_refuses_the_push() {
        use std::sync::atomic::Ordering;
        let owners = Arc::new(MemOwners::default());
        owners.hang.store(true, Ordering::Relaxed);
        let gate = owner_gate(Some(&owners));
        let started = tokio::time::Instant::now();
        assert_eq!(
            gate.authorize_push(1, &owned_hash()).await,
            Err(PushRefusal::OwnerUnknown)
        );
        let waited = started.elapsed();
        assert!(
            waited >= SESSION_LOOKUP_TIMEOUT && waited < SESSION_LOOKUP_TIMEOUT * 2,
            "{waited:?}"
        );
    }

    /// Every owner lookup permit held past the budget: the push waits the
    /// whole budget for one, then is refused without a lookup, though the
    /// recording has no owner.
    #[tokio::test(start_paused = true)]
    async fn owner_lookups_busy_past_the_budget_refuse_the_push() {
        let owners = Arc::new(MemOwners::default());
        let gate = owner_gate(Some(&owners));
        let _all = gate
            .owner_lookups
            .try_acquire_many(OWNER_LOOKUPS as u32)
            .unwrap();
        let started = tokio::time::Instant::now();
        assert_eq!(
            gate.authorize_push(1, &owned_hash()).await,
            Err(PushRefusal::OwnerUnknown)
        );
        let waited = started.elapsed();
        assert!(
            waited >= SESSION_LOOKUP_TIMEOUT && waited < SESSION_LOOKUP_TIMEOUT * 2,
            "{waited:?}"
        );
    }

    /// A permit freed within the budget: the push waits for it, then looks
    /// the owner up, and is allowed for a record naming the pusher or none.
    #[tokio::test(start_paused = true)]
    async fn a_push_waits_for_an_owner_lookup_permit() {
        let hash = owned_hash();
        let freed = Duration::from_secs(4);
        for (record, why) in [
            (Some(owner_record(&hash, OWNER_UUID)), "owned by the pusher"),
            (None, "no owner record"),
        ] {
            let owners = Arc::new(MemOwners::default());
            if let Some(body) = record {
                seed_owner(&owners, &hash, body);
            }
            let gate = owner_gate(Some(&owners));
            let _others = gate
                .owner_lookups
                .try_acquire_many(OWNER_LOOKUPS as u32 - 1)
                .unwrap();
            let last = gate.owner_lookups.try_acquire().unwrap();
            let started = tokio::time::Instant::now();
            let (pushed, ()) = tokio::join!(gate.authorize_push(1, &hash), async move {
                tokio::time::sleep(freed).await;
                drop(last);
            });
            let (sub, _) = pushed.expect(why);
            assert_eq!(sub, OWNER_UUID, "{why}");
            let waited = started.elapsed();
            assert!(
                waited >= freed && waited < SESSION_LOOKUP_TIMEOUT,
                "{why}: {waited:?}"
            );
        }
    }

    /// The permit wait and the lookup share one budget: a 3 s wait for a
    /// permit, then a 3 s lookup, is refused at 5 s, though each alone fits.
    #[tokio::test(start_paused = true)]
    async fn the_permit_wait_and_the_lookup_share_one_budget() {
        let hash = owned_hash();
        let owners = Arc::new(MemOwners::default());
        seed_owner(&owners, &hash, owner_record(&hash, OWNER_UUID));
        let part = Duration::from_secs(3);
        *owners.delay.lock().unwrap() = part;
        let gate = owner_gate(Some(&owners));

        // The lookup alone fits the budget.
        let (sub, _) = gate.authorize_push(1, &hash).await.unwrap();
        assert_eq!(sub, OWNER_UUID);

        let _others = gate
            .owner_lookups
            .try_acquire_many(OWNER_LOOKUPS as u32 - 1)
            .unwrap();
        let last = gate.owner_lookups.try_acquire().unwrap();
        let started = tokio::time::Instant::now();
        let (pushed, ()) = tokio::join!(gate.authorize_push(1, &hash), async move {
            tokio::time::sleep(part).await;
            drop(last);
        });
        assert_eq!(pushed, Err(PushRefusal::OwnerUnknown));
        let waited = started.elapsed();
        assert!(
            waited >= SESSION_LOOKUP_TIMEOUT && waited < part * 2,
            "{waited:?}"
        );
    }

    /// Pushes with no session keep session lookups busy; they must not
    /// refuse a publisher's push, whose session is held.
    #[tokio::test]
    async fn busy_session_lookups_do_not_block_owner_lookups() {
        let owners = Arc::new(MemOwners::default());
        let hash = owned_hash();
        seed_owner(&owners, &hash, owner_record(&hash, OWNER_UUID));
        let gate = owner_gate(Some(&owners));
        let _all = gate
            .lookups
            .try_acquire_many(SESSION_LOOKUPS as u32)
            .unwrap();
        let (sub, _) = gate.authorize_push(1, &hash).await.unwrap();
        assert_eq!(sub, OWNER_UUID);
    }

    #[tokio::test(start_paused = true)]
    async fn without_an_owner_store_the_check_is_skipped() {
        let gate = owner_gate(None);
        // Not even an owner lookup permit is needed, so none is waited for.
        let _all = gate
            .owner_lookups
            .try_acquire_many(OWNER_LOOKUPS as u32)
            .unwrap();
        let started = tokio::time::Instant::now();
        let (sub, _) = gate.authorize_push(1, &owned_hash()).await.unwrap();
        assert_eq!(sub, OWNER_UUID);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// The owner check runs last: a push the session, a suspension or a
    /// block refuses costs no owner read.
    #[tokio::test]
    async fn the_owner_check_runs_after_the_other_refusals() {
        use std::sync::atomic::Ordering;
        let owners = Arc::new(MemOwners::default());
        owners.down.store(true, Ordering::Relaxed);
        let hash = owned_hash();

        let gate = owner_gate(Some(&owners));
        assert_eq!(
            gate.authorize_push(2, &hash).await,
            Err(PushRefusal::NoSession)
        );
        gate.moderation.block_for_test(&hash);
        assert_eq!(
            gate.authorize_push(1, &hash).await,
            Err(PushRefusal::Blocked)
        );
        gate.moderation.suspend_for_test(OWNER_UUID, false);
        assert_eq!(
            gate.authorize_push(1, &hash).await,
            Err(PushRefusal::Suspended)
        );
    }

    #[tokio::test]
    async fn sessions_need_the_entitlement_audience_and_a_person() {
        let h = harness();
        let sk = key();
        for (t, want) in [
            (token("u1", "arkavo", &[], &[]), StatusCode::FORBIDDEN),
            (
                token("u1", "other", &[DEFAULT_PUBLISH_ENTITLEMENT], &[]),
                StatusCode::UNAUTHORIZED,
            ),
            (
                token(
                    "client:x",
                    "arkavo",
                    &[DEFAULT_PUBLISH_ENTITLEMENT],
                    &["service-account"],
                ),
                StatusCode::FORBIDDEN,
            ),
            ("garbage".to_string(), StatusCode::UNAUTHORIZED),
            (long_lived("u1"), StatusCode::UNAUTHORIZED),
        ] {
            let (status, _) = call(&h.app, "POST", "/publish/sessions", &t, signed(&sk, &t)).await;
            assert_eq!(status, want, "{t}");
        }
    }

    #[tokio::test]
    async fn suspension_is_audited_stops_sessions_and_pushes_and_can_be_lifted() {
        let h = harness();
        let sk = key();
        let ep = sk.public();
        let tok = creator("u1");
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED);
        h.gate.connected(1, Some(ep));

        let (status, rec) = call(
            &h.app,
            "PUT",
            "/moderation/suspensions/arkavo:u1",
            &operator(),
            Some(serde_json::json!({ "reason": "repeated violations", "reportId": "r-1", "hideCatalog": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rec}");
        assert_eq!(rec["subject"], "u1");
        assert_eq!(rec["by"], "client:moderation");
        assert_eq!(rec["reportId"], "r-1");
        let stored: Suspension =
            serde_json::from_slice(&h.store.records.lock().unwrap()["suspensions/u1"]).unwrap();
        assert!(stored.hide_catalog);

        // An open session no longer pushes; a new one cannot be opened.
        assert_eq!(
            h.gate.authorize_push(1, &"b".repeat(64)).await,
            Err(PushRefusal::Suspended)
        );
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, lifted) = call(
            &h.app,
            "DELETE",
            "/moderation/suspensions/u1",
            &operator(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(lifted["liftedBy"], "client:moderation");
        // The record is kept, marked lifted: it is the audit trail.
        let stored: Suspension =
            serde_json::from_slice(&h.store.records.lock().unwrap()["suspensions/u1"]).unwrap();
        assert!(stored.lifted_at.is_some());
        assert!(h.gate.authorize_push(1, &"b".repeat(64)).await.is_ok());
    }

    #[tokio::test]
    async fn blocked_hashes_are_refused_for_push() {
        let h = harness();
        let hash = "C".repeat(64);
        let (status, rec) = call(
            &h.app,
            "PUT",
            &format!("/moderation/blocks/{hash}"),
            &operator(),
            Some(serde_json::json!({ "reason": "takedown", "reportId": "r-2" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rec}");
        assert_eq!(rec["hash"], "c".repeat(64));
        assert!(h.gate.moderation.is_blocked(&hash));
        let ep = endpoint();
        h.gate.open_session(ep, "u2", Duration::from_secs(60));
        h.gate.connected(3, Some(ep));
        assert_eq!(
            h.gate.authorize_push(3, &hash).await,
            Err(PushRefusal::Blocked)
        );

        let (_, list) = call(&h.app, "GET", "/moderation/blocks", &operator(), None).await;
        assert_eq!(list.as_array().unwrap().len(), 1);
        call(
            &h.app,
            "DELETE",
            &format!("/moderation/blocks/{hash}"),
            &operator(),
            None,
        )
        .await;
        assert!(!h.gate.moderation.is_blocked(&hash));
    }

    /// `PUT /moderation/blocks/{hash}` with `body`, as the operator.
    async fn put_block(
        h: &Harness,
        hash: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        call(
            &h.app,
            "PUT",
            &format!("/moderation/blocks/{hash}"),
            &operator(),
            Some(body),
        )
        .await
    }

    /// The stored block record and every audit event of `hash`'s blocks.
    fn stored_block(
        h: &Harness,
        hash: &str,
    ) -> (Option<serde_json::Value>, Vec<serde_json::Value>) {
        let records = h.store.records.lock().unwrap();
        let stored = records
            .get(&format!("blocks/{hash}"))
            .map(|b| serde_json::from_slice(b).unwrap());
        let audits = records
            .iter()
            .filter(|(k, _)| k.starts_with("audit/") && k.contains(hash))
            .map(|(_, b)| serde_json::from_slice(b).unwrap())
            .collect();
        (stored, audits)
    }

    #[tokio::test]
    async fn a_block_naming_the_owner_passes_the_check() {
        let owners = Arc::new(MemOwners::default());
        let hash = owned_hash();
        seed_owner(&owners, &hash, owner_record(&hash, OWNER_UUID));
        for named in [OWNER_UUID.to_string(), format!("arkavo:{OWNER_UUID}")] {
            let h = harness_owned(&owners);
            let (status, rec) = put_block(
                &h,
                &hash,
                serde_json::json!({ "reason": "takedown", "reportId": "r-9", "owner": named }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{rec}");
            assert_eq!(rec["owner"], OWNER_UUID, "stored canonical");
            assert_eq!(rec["ownerCheck"], "passed");
            assert!(h.gate.moderation.is_blocked(&hash));
            let (stored, audits) = stored_block(&h, &hash);
            assert_eq!(stored.unwrap()["ownerCheck"], "passed");
            assert_eq!(audits.len(), 1);
            assert_eq!(audits[0]["action"], "block");
            assert_eq!(audits[0]["record"]["owner"], OWNER_UUID);
            assert_eq!(audits[0]["record"]["ownerCheck"], "passed");
        }
    }

    #[tokio::test]
    async fn a_block_naming_another_owner_or_none_is_refused() {
        let owners = Arc::new(MemOwners::default());
        let hash = owned_hash();
        seed_owner(&owners, &hash, owner_record(&hash, OWNER_UUID));
        let unowned = "d".repeat(64);
        let h = harness_owned(&owners);
        for (hash, owner, want) in [
            (&hash, "u2", "recording belongs to another account"),
            (&unowned, OWNER_UUID, "recording has no owner"),
        ] {
            let (status, rec) = put_block(
                &h,
                hash,
                serde_json::json!({ "reason": "takedown", "owner": owner }),
            )
            .await;
            // The whole body: the real owner is never named.
            assert_eq!(
                (status, rec),
                (StatusCode::CONFLICT, serde_json::json!({ "error": want }))
            );
            assert!(!h.gate.moderation.is_blocked(hash));
            assert_eq!(stored_block(&h, hash), (None, vec![]), "nothing written");
        }
        // Without an owner store there is nothing to check against.
        let h = harness();
        let (status, rec) = put_block(
            &h,
            &hash,
            serde_json::json!({ "reason": "takedown", "owner": OWNER_UUID }),
        )
        .await;
        assert_eq!(
            (status, rec["error"].as_str()),
            (StatusCode::CONFLICT, Some("recording has no owner"))
        );
    }

    #[tokio::test]
    async fn a_block_whose_owner_record_cant_be_read_is_502() {
        let owners = Arc::new(MemOwners::default());
        let hash = owned_hash();
        let h = harness_owned(&owners);
        let body = serde_json::json!({ "reason": "takedown", "owner": OWNER_UUID });
        owners
            .down
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, rec) = put_block(&h, &hash, body.clone()).await;
        assert_eq!(
            (status, rec["error"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("storage unavailable"))
        );
        owners
            .down
            .store(false, std::sync::atomic::Ordering::Relaxed);
        seed_owner(&owners, &hash, Bytes::from_static(b"not json"));
        let (status, rec) = put_block(&h, &hash, body).await;
        assert_eq!(
            (status, rec["error"].as_str()),
            (StatusCode::BAD_GATEWAY, Some("storage unavailable"))
        );
        assert!(!h.gate.moderation.is_blocked(&hash));
        assert_eq!(stored_block(&h, &hash), (None, vec![]));
    }

    #[tokio::test]
    async fn a_null_owner_skips_the_check_and_an_absent_one_is_unchecked() {
        let owners = Arc::new(MemOwners::default());
        let h = harness_owned(&owners);
        let skipped = "e".repeat(64);
        let (status, rec) = put_block(
            &h,
            &skipped,
            serde_json::json!({ "reason": "NCII", "owner": null }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rec}");
        assert_eq!(rec["ownerCheck"], "skipped");
        assert!(rec.get("owner").is_none());
        assert!(h.gate.moderation.is_blocked(&skipped));
        assert_eq!(
            stored_block(&h, &skipped).1[0]["record"]["ownerCheck"],
            "skipped"
        );

        let legacy = "f".repeat(64);
        let (status, rec) =
            put_block(&h, &legacy, serde_json::json!({ "reason": "takedown" })).await;
        assert_eq!(status, StatusCode::OK, "{rec}");
        assert!(
            rec.get("owner").is_none() && rec.get("ownerCheck").is_none(),
            "{rec}"
        );
        assert!(h.gate.moderation.is_blocked(&legacy));
    }

    #[tokio::test]
    async fn owner_is_a_valid_subject_and_only_for_blocks() {
        let h = harness_owned(&Arc::new(MemOwners::default()));
        let (status, rec) = put_block(
            &h,
            &owned_hash(),
            serde_json::json!({ "reason": "r", "owner": "a..b" }),
        )
        .await;
        assert_eq!(
            (status, rec["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid owner"))
        );
        for uri in [
            "/moderation/suspensions/u1",
            "/moderation/blocks/catalogs/u1",
        ] {
            let (status, rec) = call(
                &h.app,
                "PUT",
                uri,
                &operator(),
                Some(serde_json::json!({ "reason": "r", "owner": "u1" })),
            )
            .await;
            assert_eq!(
                (status, rec["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("owner applies to blocks")),
                "{uri}"
            );
        }
        assert!(
            h.store.records.lock().unwrap().is_empty(),
            "nothing written"
        );
    }

    #[tokio::test]
    async fn only_allowlisted_service_tokens_operate() {
        let h = harness();
        let body = Some(serde_json::json!({ "reason": "x" }));
        for (t, want) in [
            (creator("u1"), StatusCode::FORBIDDEN),
            (
                token("client:other", "other", &[], &["service-account"]),
                StatusCode::FORBIDDEN,
            ),
            (
                token("client:moderation", "moderation", &[], &[]),
                StatusCode::FORBIDDEN,
            ),
            (
                token(
                    "client:moderation",
                    "someone-else",
                    &[],
                    &["service-account"],
                ),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (status, _) = call(
                &h.app,
                "PUT",
                "/moderation/suspensions/u9",
                &t,
                body.clone(),
            )
            .await;
            assert_eq!(status, want, "{t}");
        }
        assert!(h.store.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn bad_operator_input_is_refused() {
        let h = harness();
        let op = operator();
        for (uri, body) in [
            (
                "/moderation/suspensions/a..b",
                serde_json::json!({ "reason": "x" }),
            ),
            (
                "/moderation/suspensions/u1",
                serde_json::json!({ "reason": "  " }),
            ),
            (
                "/moderation/suspensions/u1",
                serde_json::json!({ "reason": "x", "reportId": "a b" }),
            ),
            (
                "/moderation/blocks/xyz",
                serde_json::json!({ "reason": "x" }),
            ),
        ] {
            let (status, _) = call(&h.app, "PUT", uri, &op, Some(body.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}");
        }
    }

    /// A per-subject record is stored under the subject's canonical form,
    /// and only when that form is canonical itself, as the sweep's strict
    /// read requires of the key ([`is_canonical_subject`]):
    /// `arkavo:arkavo:<uuid>` would be stored as `arkavo:<uuid>`, which
    /// every sweep would refuse. It is refused before anything is written,
    /// its audit record included.
    #[tokio::test]
    async fn a_subject_whose_canonical_form_is_not_canonical_is_refused() {
        const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
        let body = Some(serde_json::json!({ "reason": "x" }));
        let routes = [
            ("suspensions", SUSPENSIONS),
            ("blocks/catalogs", CATALOG_BLOCKS),
        ];
        let h = harness();
        for (route, _) in routes {
            let uri = format!("/moderation/{route}/arkavo:arkavo:{UUID}");
            let (status, reply) = call(&h.app, "PUT", &uri, &operator(), body.clone()).await;
            assert_eq!(
                (status, reply["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("invalid subject")),
                "{uri}"
            );
        }
        assert!(h.store.records.lock().unwrap().is_empty());
        assert!(h.gate.moderation.active_suspensions().is_empty());
        assert!(h.gate.moderation.active_catalog_blocks().is_empty());

        // `<uuid>` and `arkavo:<uuid>` are still one account, keyed `<uuid>`.
        for sub in [UUID.to_string(), format!("arkavo:{UUID}")] {
            let h = harness();
            for (route, kind) in routes {
                let uri = format!("/moderation/{route}/{sub}");
                let (status, reply) = call(&h.app, "PUT", &uri, &operator(), body.clone()).await;
                assert_eq!(status, StatusCode::OK, "{uri} {reply}");
                assert_eq!(reply["subject"], UUID, "{uri}");
                assert!(
                    h.store
                        .records
                        .lock()
                        .unwrap()
                        .contains_key(&format!("{kind}/{UUID}")),
                    "{uri}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_failed_write_changes_nothing() {
        let h = harness();
        *h.store.fail.lock().unwrap() = true;
        let (status, _) = call(
            &h.app,
            "PUT",
            "/moderation/suspensions/u1",
            &operator(),
            Some(serde_json::json!({ "reason": "x" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!h.gate.moderation.is_suspended("u1"));
    }

    /// Request bodies and stored records are JSON objects: the same values
    /// as an array, which a derived struct also reads, are refused.
    #[tokio::test]
    async fn requests_and_records_as_arrays_are_refused() {
        use crate::creator_catalog::test_support::array_form;
        let h = harness();
        let sk = key();
        let ep = sk.public();
        let tok = creator("u1");
        let session = format!("sessions/{ep}");
        let body = signed(&sk, &tok).unwrap();
        let array = serde_json::json!([body["endpointId"], body["timestamp"], body["signature"]]);
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, Some(array)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!h.store.records.lock().unwrap().contains_key(&session));
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);

        // The stored session record, its tagged bytes kept as they are.
        let raw = h.store.records.lock().unwrap()[&session].clone();
        assert!(h.gate.unseal(&ep, &raw).is_some());
        let sealed: SealedRecord = serde_json::from_slice(&raw).unwrap();
        let array = format!(
            "[{},{},{}]",
            serde_json::to_string(&sealed.kid).unwrap(),
            sealed.record.get(),
            serde_json::to_string(&sealed.tag).unwrap()
        );
        assert!(h.gate.unseal(&ep, array.as_bytes()).is_none());

        // An operator's action.
        let (status, _) = call(
            &h.app,
            "PUT",
            "/moderation/suspensions/u2",
            &operator(),
            Some(serde_json::json!(["repeated violations", null, true])),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!h.gate.moderation.is_suspended("u2"));

        // Stored suspensions, blocks and catalog blocks.
        let store = MemModeration::default();
        let suspension = Suspension {
            subject: "u3".into(),
            reason: "r".into(),
            report_id: None,
            hide_catalog: true,
            by: "client:m".into(),
            at: 1,
            lifted_by: None,
            lifted_at: None,
        };
        let block = Block {
            hash: "ab".repeat(32),
            reason: "r".into(),
            report_id: None,
            owner: None,
            owner_check: None,
            by: "client:m".into(),
            at: 1,
            lifted_by: None,
            lifted_at: None,
        };
        let catalog_block = CatalogBlock {
            subject: "u4".into(),
            reason: "r".into(),
            report_id: None,
            by: "client:m".into(),
            at: 1,
            lifted_by: None,
            lifted_at: None,
        };
        let m = Moderation::default();
        for as_array in [false, true] {
            for (kind, key, record) in [
                (SUSPENSIONS, "u3", serde_json::to_vec(&suspension).unwrap()),
                (
                    BLOCKS,
                    block.hash.as_str(),
                    serde_json::to_vec(&block).unwrap(),
                ),
                (
                    CATALOG_BLOCKS,
                    "u4",
                    serde_json::to_vec(&catalog_block).unwrap(),
                ),
            ] {
                let record = if as_array {
                    array_form(&record)
                } else {
                    record
                };
                store
                    .put_record(kind, key, Bytes::from(record))
                    .await
                    .unwrap();
            }
            m.reload(&store).await.unwrap();
            assert_eq!(m.is_suspended("u3"), !as_array);
            assert_eq!(m.is_blocked(&block.hash), !as_array);
            assert_eq!(m.catalog_hidden("u4"), !as_array);
        }
    }

    #[tokio::test]
    async fn reload_reads_active_records_and_keeps_the_view_on_error() {
        let store = MemModeration::default();
        let active = Suspension {
            subject: "u1".into(),
            reason: "r".into(),
            report_id: None,
            hide_catalog: false,
            by: "client:m".into(),
            at: 1,
            lifted_by: None,
            lifted_at: None,
        };
        let mut lifted = active.clone();
        lifted.subject = "u2".into();
        lifted.lifted_at = Some(2);
        for s in [&active, &lifted] {
            store
                .put_record(
                    SUSPENSIONS,
                    &s.subject,
                    Bytes::from(serde_json::to_vec(s).unwrap()),
                )
                .await
                .unwrap();
        }
        let m = Moderation::default();
        m.reload(&store).await.unwrap();
        assert!(m.is_suspended("arkavo:u1"));
        assert!(!m.is_suspended("u2"));
        *store.fail.lock().unwrap() = true;
        assert!(m.reload(&store).await.is_err());
        assert!(
            m.is_suspended("u1"),
            "a storage blip must not lift a suspension"
        );
    }

    #[tokio::test]
    async fn a_session_needs_proof_of_the_endpoint_key() {
        let h = harness();
        let tok = creator("u1");
        let mine = key();
        let victim = key().public();

        // Someone else's endpoint ID, signed with my key: refused.
        let mut body = signed(&mine, &tok).unwrap();
        body["endpointId"] = serde_json::json!(victim.to_string());
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // A signature made for another token cannot be replayed with this one.
        let other = creator("u2");
        let (status, _) = call(
            &h.app,
            "POST",
            "/publish/sessions",
            &tok,
            signed(&mine, &other),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Stale timestamp, missing or malformed signature.
        let ep = mine.public();
        let old = now_secs() - SESSION_SKEW_SECS - 10;
        let stale = serde_json::json!({
            "endpointId": ep.to_string(),
            "timestamp": old,
            "signature": hex::encode(mine.sign(&session_message(&ep, &tok, old)).to_bytes()),
        });
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, Some(stale)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        for bad in [
            serde_json::json!({ "endpointId": ep.to_string() }),
            serde_json::json!({ "endpointId": ep.to_string(), "timestamp": now_secs(), "signature": "zz" }),
        ] {
            let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, Some(bad)).await;
            assert!(status.is_client_error(), "{status}");
        }
        h.gate.connected(5, Some(victim));
        assert_eq!(
            h.gate.authorize_push(5, &"a".repeat(64)).await,
            Err(PushRefusal::NoSession)
        );
    }

    #[tokio::test]
    async fn every_change_is_kept_in_the_audit_history() {
        let h = harness();
        let op = operator();
        let body = |r: &str| Some(serde_json::json!({ "reason": r }));
        call(
            &h.app,
            "PUT",
            "/moderation/suspensions/u1",
            &op,
            body("first"),
        )
        .await;
        call(&h.app, "DELETE", "/moderation/suspensions/u1", &op, None).await;
        call(
            &h.app,
            "PUT",
            "/moderation/suspensions/u1",
            &op,
            body("second"),
        )
        .await;
        let hash = "e".repeat(64);
        call(
            &h.app,
            "PUT",
            &format!("/moderation/blocks/{hash}"),
            &op,
            body("takedown"),
        )
        .await;

        let records = h.store.records.lock().unwrap();
        let mut events: Vec<(String, serde_json::Value)> = records
            .iter()
            .filter(|(k, _)| k.starts_with("audit/"))
            .map(|(k, v)| (k.clone(), serde_json::from_slice(v).unwrap()))
            .collect();
        events.sort_by(|a, b| a.0.cmp(&b.0));
        let actions: Vec<&str> = events
            .iter()
            .map(|(_, e)| e["action"].as_str().unwrap())
            .collect();
        assert_eq!(actions, ["block", "suspend", "lift_suspension", "suspend"]);
        let reasons: Vec<&str> = events
            .iter()
            .filter(|(k, _)| k.starts_with("audit/suspensions/u1/"))
            .map(|(_, e)| e["record"]["reason"].as_str().unwrap())
            .collect();
        assert_eq!(reasons, ["first", "first", "second"]);
        // The current record is the latest; history survives the overwrite.
        let current: Suspension = serde_json::from_slice(&records["suspensions/u1"]).unwrap();
        assert_eq!(current.reason, "second");
    }

    /// A decision service whose answer the test sets: permit, deny or down.
    #[derive(Default)]
    struct Pdp {
        answer: std::sync::atomic::AtomicU8,
        calls: std::sync::atomic::AtomicUsize,
    }

    const PERMIT: u8 = 0;
    const DENY: u8 = 1;
    const DOWN: u8 = 2;

    impl crate::authz::DecisionProvider for Pdp {
        async fn decide(
            &self,
            req: crate::authz::DecisionRequest,
        ) -> anyhow::Result<crate::authz::Decisions> {
            use std::sync::atomic::Ordering;
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self.answer.load(Ordering::SeqCst);
            anyhow::ensure!(answer != DOWN, "pdp down");
            Ok(req
                .resources
                .into_iter()
                .map(|(id, _)| (id, (answer == PERMIT).into()))
                .collect())
        }
    }

    fn deciding(mode: PublishDecisions) -> (Harness, Arc<Pdp>) {
        let pdp = Arc::new(Pdp::default());
        let decider = PublishDecider::new(
            mode,
            Some(Arc::clone(&pdp) as crate::authz::SharedDecisionProvider),
            DEFAULT_PUBLISH_ENTITLEMENT.into(),
            Some(serde_json::json!({ "kind": "environment", "region": "us-east-1" })),
        )
        .unwrap();
        (harness_with(Arc::new(decider)), pdp)
    }

    fn set(pdp: &Pdp, answer: u8) {
        pdp.answer
            .store(answer, std::sync::atomic::Ordering::SeqCst);
    }

    #[tokio::test]
    async fn pdp_decides_sessions_and_replaces_the_local_entitlement_check() {
        let (h, pdp) = deciding(PublishDecisions::Pdp);
        // No entitlement in the token, but the PDP permits: the PDP decides.
        let tok = token("arkavo:u1", "arkavo", &[], &[]);
        let sk = key();
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        set(&pdp, DENY);
        let sk = key();
        let tok = creator("arkavo:u2");
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "publishing not permitted");

        set(&pdp, DOWN);
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "decision service unavailable");
    }

    #[tokio::test]
    async fn pdp_sessions_store_only_the_person_and_pushes_trust_the_session() {
        let (h, pdp) = deciding(PublishDecisions::Pdp);
        let sk = key();
        let ep = sk.public();
        let tok = creator("arkavo:u1");
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let raw = h.store.records.lock().unwrap()[&format!("sessions/{ep}")].clone();
        assert!(!String::from_utf8_lossy(&raw).contains(&tok));
        let stored: SessionRecord = h.gate.unseal(&ep, &raw).unwrap();
        let chain = stored.chain.expect("chain stored");
        assert_eq!(
            serde_json::to_value(&chain).unwrap(),
            serde_json::json!([{ "kind": "subject", "claims": { "sub": "arkavo:u1" } }])
        );

        // Another instance reads the session back; the PDP isn't asked again.
        let other = other_instance(&h).with_decider(Arc::clone(&h.gate.decider));
        other.connected(1, Some(ep));
        let before = pdp.calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(other.authorize_push(1, &"a".repeat(64)).await.is_ok());
        assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst), before);
    }

    /// A refusal's log line gives the account, status and reason, never the
    /// entitlements.
    #[tokio::test]
    async fn a_refused_publisher_is_logged_without_entitlements() {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for (answer, reason) in [
            (DENY, "publishing not permitted"),
            (DOWN, "decision service unavailable"),
        ] {
            let (h, pdp) = deciding(PublishDecisions::Pdp);
            set(&pdp, answer);
            let sk = key();
            let tok = creator("arkavo:refused-account");
            let lines = Lines::default();
            let writer = lines.clone();
            let logs = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let guard = tracing::subscriber::set_default(logs);
            let (status, _) =
                call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
            drop(guard);
            assert!(status.is_client_error() || status.is_server_error());
            let logged_status = format!("status={status}");
            let log = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
            assert!(log.contains("Publisher refused"), "{log}");
            assert!(log.contains(reason), "{log}");
            assert!(log.contains(&logged_status), "{log}");
            assert!(log.contains("sub=arkavo:refused-account"), "{log}");
            assert!(!log.contains("/attr/"), "{log}");
        }
    }

    #[tokio::test]
    async fn pdp_pushes_hold_for_the_permitted_session_and_need_one() {
        // The session's Permit holds whatever the PDP says later, until the
        // session expires (tdf-iroh-s3#44).
        for answer in [DENY, DOWN] {
            let (h, pdp) = deciding(PublishDecisions::Pdp);
            let sk = key();
            let tok = creator("arkavo:u1");
            let (status, _) =
                call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
            assert_eq!(status, StatusCode::CREATED);
            set(&pdp, answer);
            h.gate.connected(1, Some(sk.public()));
            assert!(h.gate.authorize_push(1, &"a".repeat(64)).await.is_ok());
            assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        }

        // A session the PDP never permitted (opened while decisions were
        // local) has no chain, and pushes on it are refused.
        let (h, _) = deciding(PublishDecisions::Pdp);
        let ep = endpoint();
        h.gate
            .open_session(ep, "arkavo:u1", Duration::from_secs(60));
        h.gate.connected(2, Some(ep));
        assert_eq!(
            h.gate.authorize_push(2, &"a".repeat(64)).await,
            Err(PushRefusal::NoSession)
        );
    }

    #[tokio::test]
    async fn shadow_enforces_the_local_answer() {
        let (h, pdp) = deciding(PublishDecisions::Shadow);
        // Entitled locally, denied by the PDP: allowed.
        set(&pdp, DENY);
        let sk = key();
        let tok = creator("arkavo:u1");
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED);
        h.gate.connected(1, Some(sk.public()));
        assert!(h.gate.authorize_push(1, &"a".repeat(64)).await.is_ok());
        // The PDP denied it, so it keeps no chain: after a switch to `pdp`
        // its pushes would be refused.
        let raw = h.store.records.lock().unwrap()[&format!("sessions/{}", sk.public())].clone();
        let stored: SessionRecord = h.gate.unseal(&sk.public(), &raw).unwrap();
        assert!(stored.chain.is_none());

        // Not entitled locally, permitted by the PDP: refused.
        set(&pdp, PERMIT);
        let sk = key();
        let tok = token("arkavo:u2", "arkavo", &[], &[]);
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "publishing entitlement required");

        // The PDP being down changes nothing.
        set(&pdp, DOWN);
        let sk = key();
        let tok = creator("arkavo:u3");
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn device_tokens_are_verified_only_when_the_pdp_is_asked() {
        let bad = [("x-entity-token", "not-a-cwt")];
        let tok = creator("arkavo:u1");

        let h = harness();
        let sk = key();
        let (status, _) = call_with(
            &h.app,
            "POST",
            "/publish/sessions",
            &tok,
            &bad,
            signed(&sk, &tok),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "local mode ignores device tokens"
        );

        let (h, pdp) = deciding(PublishDecisions::Pdp);
        let sk = key();
        let (status, body) = call_with(
            &h.app,
            "POST",
            "/publish/sessions",
            &tok,
            &bad,
            signed(&sk, &tok),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid entity token");
        assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn suspensions_still_apply_when_the_pdp_decides() {
        let (h, _) = deciding(PublishDecisions::Pdp);
        h.gate.moderation.suspend_for_test("arkavo:u1", false);
        let sk = key();
        let tok = creator("arkavo:u1");
        let (status, body) =
            call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "publishing suspended");
    }

    #[tokio::test]
    async fn shadow_asks_for_suspended_subjects_and_still_refuses_them() {
        use std::sync::atomic::Ordering;
        let (h, pdp) = deciding(PublishDecisions::Shadow);
        set(&pdp, DENY);
        let sk = key();
        let tok = creator("arkavo:u1");
        let (status, _) = call(&h.app, "POST", "/publish/sessions", &tok, signed(&sk, &tok)).await;
        assert_eq!(status, StatusCode::CREATED);
        h.gate.moderation.suspend_for_test("arkavo:u1", false);

        // The session route asks the PDP, then enforces the suspension.
        let before = pdp.calls.load(Ordering::SeqCst);
        let sk2 = key();
        let (status, body) = call(
            &h.app,
            "POST",
            "/publish/sessions",
            &tok,
            signed(&sk2, &tok),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "publishing suspended");
        assert_eq!(pdp.calls.load(Ordering::SeqCst), before + 1);

        // A push on the session opened before the suspension is refused
        // without asking.
        h.gate.connected(1, Some(sk.public()));
        assert_eq!(
            h.gate.authorize_push(1, &"a".repeat(64)).await,
            Err(PushRefusal::Suspended)
        );
        assert_eq!(pdp.calls.load(Ordering::SeqCst), before + 1);
    }

    #[tokio::test]
    async fn catalog_blocks_are_audited_hide_the_catalog_and_can_be_lifted() {
        let h = harness();
        let op = operator();
        let (status, body) = call(
            &h.app,
            "PUT",
            "/moderation/blocks/catalogs/arkavo:u1",
            &op,
            Some(serde_json::json!({ "reason": "suspended", "reportId": "r-1" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["subject"], "u1");
        assert!(h.gate.moderation.catalog_hidden("arkavo:u1"));
        assert!(h.gate.moderation.catalog_hidden("u1"));
        assert!(!h.gate.moderation.catalog_hidden("u2"));
        // Stored under its own prefix, never read back as a hash block.
        assert!(
            h.store
                .records
                .lock()
                .unwrap()
                .contains_key("catalog-blocks/u1")
        );
        let view = Moderation::default();
        view.reload(h.store.as_ref()).await.unwrap();
        assert!(view.catalog_hidden("u1"));
        assert!(view.active_blocks().is_empty());

        let (status, list) = call(&h.app, "GET", "/moderation/blocks/catalogs", &op, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);

        let (status, _) = call(
            &h.app,
            "DELETE",
            "/moderation/blocks/catalogs/u1",
            &op,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!h.gate.moderation.catalog_hidden("u1"));
        let audit = h
            .store
            .records
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with("audit/catalog-blocks/u1/"))
            .count();
        assert_eq!(audit, 2);

        // Only operators.
        let tok = creator("u3");
        let (status, _) = call(
            &h.app,
            "PUT",
            "/moderation/blocks/catalogs/u3",
            &tok,
            Some(serde_json::json!({ "reason": "x" })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_hide_catalog_suspension_still_hides_the_catalog() {
        let m = Moderation::default();
        m.suspend_for_test("u1", false);
        assert!(!m.catalog_hidden("u1"));
        m.suspend_for_test("u2", true);
        assert!(m.catalog_hidden("arkavo:u2"));
    }

    /// Over two device tokens is refused before any is verified; two get as
    /// far as verification.
    #[tokio::test]
    async fn a_third_device_token_is_refused_by_name() {
        let (h, pdp) = deciding(PublishDecisions::Pdp);
        let tok = creator("arkavo:u1");
        for (devices, status, error) in [
            (2, StatusCode::UNAUTHORIZED, "invalid entity token"),
            (3, StatusCode::BAD_REQUEST, "at most 2 device tokens"),
        ] {
            let sk = key();
            let got = call_with(
                &h.app,
                "POST",
                "/publish/sessions",
                &tok,
                &vec![("x-entity-token", "not-a-cwt"); devices],
                signed(&sk, &tok),
            )
            .await;
            assert_eq!(got.0, status, "{devices} device tokens");
            assert_eq!(got.1["error"], error);
        }
        assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn shadow_ignores_a_bad_device_token_and_skips_the_pdp() {
        let (h, pdp) = deciding(PublishDecisions::Shadow);
        let tok = creator("arkavo:u1");
        let sk = key();
        let (status, _) = call_with(
            &h.app,
            "POST",
            "/publish/sessions",
            &tok,
            &[("x-entity-token", "not-a-cwt")],
            signed(&sk, &tok),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(pdp.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
