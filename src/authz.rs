//! Entitlement decisions for the catalog, delegated to one PDP (the
//! platform) — this node never evaluates policy locally.
//!
//! Two clients, chosen by `[catalog.authz] protocol`:
//! - `authzen` (default): [`AuthZenClient`] posts AuthZEN 1.0 access
//!   evaluations to the arkavo-rs facade, found through
//!   `/.well-known/authzen-configuration` (same origin, https only), in
//!   batches of at most 500, pairing answers to items one-to-one.
//! - `opentdf-v2`: [`ConnectAuthzClient`] calls the platform's OpenTDF
//!   authorization service (authorization.v2 `GetDecisionMultiResource`)
//!   directly, over ConnectRPC's JSON mapping (a plain HTTP POST of the
//!   proto-JSON request — no codegen). It sends exactly what the facade
//!   sends upstream (arkavo-rs `authzen::translate`), so the answers are
//!   the same: the person's allowlisted claims, each device as its
//!   DeviceCheck token alone, the environment's allowlisted claims.
//!
//! ## Contract (verified against the platform source)
//!
//! `JustInTimePDP.resolveEntitiesFromEntityChain` round-trips every chain
//! entity through ERS `ResolveEntities`, and the Patreon ERS resolves
//! `Entity_Claims` entities via `resolveFromClaims` (lookup order:
//! `patreon_access_token` → `patreon_user_id` → `email` →
//! `preferred_username`). So the default request shape is an entityChain
//! whose SUBJECT entity carries claims this node extracted from the
//! *verified* PE CWT (`arkavo_patreon.patreon_user_id`, `email`).
//!
//! Two contract facts that shape this client:
//! - `entityIdentifier.token` is parsed by the ERS with a JWT parser —
//!   Arkavo CWTs (CBOR) fail that parse, so token mode only works for
//!   JWT-issuing IdPs (kept available via config for that case).
//! - CATEGORY_ENVIRONMENT entities are *skipped* by the decision flow
//!   (`skipEnvironmentEntities=true`); NPE device/environment entities are
//!   forwarded for forward-compatibility but do not affect decisions yet.
//!
//! Unconfigured ⇒ no provider: catalog reads answer 502
//! `decision unavailable`, and `pdp` publish decisions fail closed.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use tracing::warn;

/// What a chain entity stands for. Explicit, not inferred from whether a
/// token is held: a chain read back from a stored publish session keeps
/// its devices but no tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntityKind {
    /// The person entity (category SUBJECT).
    Subject,
    /// An attested device (DeviceCheck CWT), sent as category ENVIRONMENT.
    Device,
    /// What this node observes (its region), sent as category ENVIRONMENT.
    Environment,
}

/// One entity in the chain, ordered PE first.
#[derive(Debug, Clone)]
pub struct ChainEntity {
    pub kind: EntityKind,
    /// Bearer token (base64url). The subject's is used only in token mode;
    /// a device's (its DeviceCheck CWT) goes to the AuthZEN PDP, which
    /// verifies it (arkavo-rs#97). `None` in a chain read back from a stored
    /// publish session.
    pub token: Option<String>,
    /// Claims the node asserts for this entity. For the PE these are
    /// extracted from the verified CWT (patreon_user_id, email, sub); for
    /// NPEs they describe the attested device or observed environment.
    pub claims: Value,
}

impl ChainEntity {
    pub fn is_subject(&self) -> bool {
        self.kind == EntityKind::Subject
    }
}

/// The AuthZEN `resource.type` a decision is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceType {
    /// A catalog (`GET /v2/catalogs/{sub}`), decided on its envelope's one
    /// attribute.
    CatalogItem,
    /// The right to publish (tdf-iroh-s3#35).
    Publisher,
}

impl ResourceType {
    pub fn as_str(self) -> &'static str {
        match self {
            ResourceType::CatalogItem => "catalog_item",
            ResourceType::Publisher => "publisher",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecisionRequest {
    pub chain: Vec<ChainEntity>,
    pub action: String,
    pub resource_type: ResourceType,
    /// (resource id, attribute-value FQNs) per catalog item.
    pub resources: Vec<(String, Vec<String>)>,
}

/// Why the platform denied, as it (and the facade, as `context.reason`)
/// passes it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    Unavailable,
    Denied,
    Device,
    OwnerOnly,
    PatreonMembership,
    SubscriptionAvailable,
}

impl DenyReason {
    /// A reason as sent; anything not listed is `Denied`.
    pub fn parse(reason: &Value) -> Self {
        match reason.as_str() {
            Some("unavailable") => Self::Unavailable,
            Some("device") => Self::Device,
            Some("owner_only") => Self::OwnerOnly,
            Some("patreon_membership") => Self::PatreonMembership,
            Some("subscription_available") => Self::SubscriptionAvailable,
            _ => Self::Denied,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Denied => "denied",
            Self::Device => "device",
            Self::OwnerOnly => "owner_only",
            Self::PatreonMembership => "patreon_membership",
            Self::SubscriptionAvailable => "subscription_available",
        }
    }
}

/// One resource's answer. A permit carries no reason; a deny carries the
/// one the PDP gave, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub permit: bool,
    pub reason: Option<DenyReason>,
}

impl Decision {
    pub const PERMIT: Self = Self {
        permit: true,
        reason: None,
    };
    pub const DENY: Self = Self {
        permit: false,
        reason: None,
    };

    /// `permit`, or a deny with `reason` (absent or `null`: none).
    fn answered(permit: bool, reason: Option<&Value>) -> Self {
        if permit {
            return Self::PERMIT;
        }
        Self {
            permit: false,
            reason: reason.filter(|r| !r.is_null()).map(DenyReason::parse),
        }
    }
}

impl From<bool> for Decision {
    fn from(permit: bool) -> Self {
        if permit { Self::PERMIT } else { Self::DENY }
    }
}

/// Per-resource answers keyed by resource id. Missing id ⇒ treat as deny.
pub type Decisions = HashMap<String, Decision>;

/// Whether `decisions` permit resource `id`: a missing one doesn't.
pub fn permits(decisions: &Decisions, id: &str) -> bool {
    decisions.get(id).is_some_and(|d| d.permit)
}

pub trait DecisionProvider: Send + Sync + 'static {
    fn decide(&self, req: DecisionRequest) -> impl Future<Output = Result<Decisions>> + Send;
}

/// Object-safe form of [`DecisionProvider`], for holders that are not
/// generic over the provider: the publish gate and the HTTP state.
pub trait DynDecisionProvider: Send + Sync + 'static {
    fn decide_dyn(
        &self,
        req: DecisionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Decisions>> + Send + '_>>;
}

impl<T: DecisionProvider> DynDecisionProvider for T {
    fn decide_dyn(
        &self,
        req: DecisionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Decisions>> + Send + '_>> {
        Box::pin(self.decide(req))
    }
}

/// One provider shared by the catalog and the publishing decisions.
pub type SharedDecisionProvider = Arc<dyn DynDecisionProvider>;

impl DecisionProvider for SharedDecisionProvider {
    async fn decide(&self, req: DecisionRequest) -> Result<Decisions> {
        // `self.decide_dyn` would be the blanket impl on the Arc itself,
        // which comes back here: call the provider inside the Arc.
        (**self).decide_dyn(req).await
    }
}

/// How the entity identifier is presented to the authorization service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntityMode {
    /// entityChain of claims-bearing entities, built from claims this node
    /// extracted from *verified* CWTs. The contract-verified default for
    /// Arkavo CWTs.
    #[default]
    Claims,
    /// entityIdentifier.token — the platform ERS parses the token itself.
    /// Only works for JWT-issuing IdPs (the ERS's parser rejects CWTs).
    Token,
}

impl std::str::FromStr for EntityMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "claims" | "" => Ok(EntityMode::Claims),
            "token" => Ok(EntityMode::Token),
            other => Err(format!("invalid entity_mode {other:?} (claims|token)")),
        }
    }
}

/// PEP↔PDP decision protocol: AuthZEN through the facade (the default), or
/// the platform's authorization service directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthzProtocol {
    OpentdfV2,
    #[default]
    Authzen,
}

impl std::str::FromStr for AuthzProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "authzen" | "" => Ok(AuthzProtocol::Authzen),
            "opentdf-v2" => Ok(AuthzProtocol::OpentdfV2),
            other => Err(format!("invalid protocol {other:?} (opentdf-v2|authzen)")),
        }
    }
}

/// How this node authenticates to the authorization service. The platform
/// REQUIRES an authenticated caller (the PEP client identity is taken from
/// the verified token), so production uses `ClientCredentials`: the node
/// mints its own short-lived service CWT from the IdP's token endpoint and
/// refreshes before expiry — a static token would silently fail-close the
/// catalog one access-token lifetime (~1h) after boot.
pub enum ServiceCredential {
    /// Fixed bearer string (tests, or externally rotated credentials).
    Static(String),
    /// OAuth client_credentials against the IdP token endpoint.
    ClientCredentials {
        token_url: String,
        client_id: String,
        client_secret: String,
    },
    /// No Authorization header (only viable if the platform runs authless —
    /// never true in production).
    None,
}

/// Refresh this long before `expires_in` elapses.
const TOKEN_REFRESH_MARGIN: std::time::Duration = std::time::Duration::from_secs(60);

struct CachedToken {
    token: String,
    expires_at: std::time::Instant,
}

#[derive(serde::Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

/// ConnectRPC-JSON client for authorization.v2.
pub struct ConnectAuthzClient {
    endpoint: String,
    credential: ServiceCredential,
    entity_mode: EntityMode,
    http: reqwest::Client,
    token_cache: tokio::sync::Mutex<Option<CachedToken>>,
}

impl ConnectAuthzClient {
    pub fn new(endpoint: String, credential: ServiceCredential, entity_mode: EntityMode) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            credential,
            entity_mode,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
            token_cache: tokio::sync::Mutex::new(None),
        }
    }

    /// The bearer token for the next decision request, minting/refreshing
    /// via client_credentials as needed. The mutex doubles as single-flight:
    /// concurrent refreshes collapse to one IdP round-trip.
    async fn bearer(&self) -> Result<Option<String>> {
        service_bearer(&self.http, &self.credential, &self.token_cache).await
    }

    /// Build the proto-JSON GetDecisionMultiResource request.
    fn build_request(&self, req: &DecisionRequest) -> Result<Value> {
        let pe = req
            .chain
            .iter()
            .find(|e| e.is_subject())
            .context("decision request has no subject entity")?;

        let entity_identifier = match self.entity_mode {
            EntityMode::Token => {
                let pe_token = pe
                    .token
                    .as_ref()
                    .context("subject entity has no token (entity_mode = token)")?;
                if req.chain.len() > 1 {
                    warn!(
                        dropped = req.chain.len() - 1,
                        "NPE/environment entities not representable in token mode"
                    );
                }
                json!({ "token": { "ephemeralId": "pe", "jwt": pe_token } })
            }
            EntityMode::Claims => json!({ "entityChain": platform_chain(pe, &req.chain) }),
        };

        Ok(json!({
            "entityIdentifier": entity_identifier,
            "action": { "name": req.action },
            "resources": req.resources.iter().map(|(id, fqns)| json!({
                "ephemeralId": id,
                "attributeValues": { "fqns": fqns },
            })).collect::<Vec<_>>(),
            "fulfillableObligationFqns": [],
        }))
    }
}

/// The entity chain as the facade sends it to the platform (arkavo-rs
/// `translate::reconstruct_chain`), every entity an Any-wrapped Struct of
/// claims: the person first (subject category, [`platform_person`]), then
/// each device as its DeviceCheck token alone (environment category,
/// `arkavo_device_token`), then the environment's allowlisted claims. The
/// platform verifies a device's token itself and binds it to the person
/// by its `iss` and `arkavo_account_id`; a device without a token (a chain
/// read back from a publish session) is not sent, since the platform would
/// deny a device it can't bind, and with it the whole chain.
fn platform_chain(pe: &ChainEntity, chain: &[ChainEntity]) -> Value {
    let mut entities = vec![claims_entity("e0", true, platform_person(pe))];
    for token in chain
        .iter()
        .filter(|e| e.kind == EntityKind::Device)
        .filter_map(|d| d.token.as_deref())
    {
        let id = format!("e{}", entities.len());
        entities.push(claims_entity(
            &id,
            false,
            json!({ DEVICE_TOKEN_CLAIM: token }),
        ));
    }
    if let Some(env) = chain.iter().find(|e| e.kind == EntityKind::Environment) {
        let id = format!("e{}", entities.len());
        entities.push(claims_entity(
            &id,
            false,
            allowlist_environment(&env.claims),
        ));
    }
    json!({ "ephemeralId": "chain", "entities": entities })
}

/// The claim a device entity carries its DeviceCheck token under.
const DEVICE_TOKEN_CLAIM: &str = "arkavo_device_token";

fn claims_entity(ephemeral_id: &str, subject: bool, claims: Value) -> Value {
    json!({
        "ephemeralId": ephemeral_id,
        "category": if subject { "CATEGORY_SUBJECT" } else { "CATEGORY_ENVIRONMENT" },
        "claims": {
            "@type": "type.googleapis.com/google.protobuf.Struct",
            "value": claims,
        },
    })
}

/// The person's claims as the facade forwards them (arkavo-rs
/// `translate::pe_claims`): `sub`, `iss`, a non-empty `arkavo_account_id`,
/// `email`, the allowlisted `arkavo_patreon` and its `patreon_user_id`,
/// and `arkavo_entitlements` filtered to the definitions the platform's
/// sources own. Nothing else (`arkavo_roles`, `idp`, `email_verified`,
/// `client_id` stay here). `iss` and `arkavo_account_id` go as verified:
/// the platform binds a device to the person by comparing them exactly.
fn platform_person(pe: &ChainEntity) -> Value {
    let claims = &pe.claims;
    let mut out = Map::new();
    out.insert(
        "sub".into(),
        claims.get("sub").cloned().unwrap_or(Value::Null),
    );
    insert_claim(&mut out, claims, "iss");
    if let Some(account) = claims
        .get("arkavo_account_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out.insert("arkavo_account_id".into(), json!(account));
    }
    insert_claim(&mut out, claims, "email");
    if let Some(patreon) = claims.get("arkavo_patreon") {
        let patreon = sanitize_patreon(patreon);
        if let Some(uid) = patreon.get("patreon_user_id") {
            out.insert("patreon_user_id".into(), uid.clone());
        }
        out.insert("arkavo_patreon".into(), patreon);
    }
    if let Some(raw) = claims.get("arkavo_entitlements") {
        match forwarded_entitlements(raw) {
            Ok(Some(entitlements)) => {
                out.insert("arkavo_entitlements".into(), entitlements);
            }
            Ok(None) => {}
            Err(count) => warn!(
                count,
                cap = MAX_FORWARDED_ENTITLEMENTS,
                "Dropping the forwarded arkavo_entitlements: over the cap"
            ),
        }
    }
    Value::Object(out)
}

/// Over this many forwarded entitlements, none is forwarded (arkavo-rs
/// `cwt_subject::MAX_FORWARDED_ENTITLEMENTS`).
const MAX_FORWARDED_ENTITLEMENTS: usize = 256;

/// The Patreon attribute namespace.
const PATREON_ATTR_PREFIX: &str = "https://patreon.arkavo.com/attr/";

/// The creator-publishing entitlement (the platform's `identity-core`
/// source).
const PUBLISH_ENTITLEMENT: &str = "https://patreon.arkavo.com/attr/arkavo-creator/value/publish";

/// The per-creator attribute identity mints into an account's own tokens.
const CREATOR_ATTR_PREFIX: &str = "https://arkavo.net/attr/creator/value/";

/// `arkavo_entitlements` as the facade forwards them (arkavo-rs
/// `cwt_subject::sanitize_patreon_entitlements`): lowercased, only
/// `campaign/value/<digits>`, `campaign-tier/value/<digits>_<[a-z0-9-]+>`
/// and `arkavo-creator/value/publish` under the Patreon namespace and
/// `https://arkavo.net/attr/creator/value/<uuid>`, de-duplicated in order.
/// `Ok(None)` for no array or nothing left; `Err(count)` over
/// [`MAX_FORWARDED_ENTITLEMENTS`], which forwards none (never truncated).
fn forwarded_entitlements(raw: &Value) -> Result<Option<Value>, usize> {
    let Some(all) = raw.as_array() else {
        return Ok(None);
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for fqn in all.iter().filter_map(Value::as_str) {
        let fqn = fqn.to_ascii_lowercase();
        if is_forwarded_entitlement(&fqn) && seen.insert(fqn.clone()) {
            out.push(Value::String(fqn));
        }
    }
    if out.is_empty() {
        return Ok(None);
    }
    if out.len() > MAX_FORWARDED_ENTITLEMENTS {
        return Err(out.len());
    }
    Ok(Some(Value::Array(out)))
}

fn is_forwarded_entitlement(fqn: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let slug = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if fqn == PUBLISH_ENTITLEMENT {
        return true;
    }
    if let Some(account) = fqn.strip_prefix(CREATOR_ATTR_PREFIX) {
        return crate::catalog_metadata::is_lower_uuid(account);
    }
    let Some(rest) = fqn.strip_prefix(PATREON_ATTR_PREFIX) else {
        return false;
    };
    if let Some(id) = rest.strip_prefix("campaign/value/") {
        return digits(id);
    }
    rest.strip_prefix("campaign-tier/value/")
        .and_then(|v| v.split_once('_'))
        .is_some_and(|(id, s)| digits(id) && slug(s))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MultiResourceResponse {
    #[serde(default)]
    resource_decisions: Vec<ResourceDecision>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceDecision {
    #[serde(default)]
    ephemeral_resource_id: String,
    #[serde(default)]
    decision: String,
    #[serde(default)]
    required_obligations: Option<Value>,
    #[serde(default)]
    deny_reason: Option<Value>,
}

impl ResourceDecision {
    /// A permit only as `DECISION_PERMIT` with no required obligation: the
    /// node fulfils none, so any is a deny.
    fn answer(&self) -> Decision {
        let obligated = match &self.required_obligations {
            None | Some(Value::Null) => false,
            Some(Value::Array(a)) => !a.is_empty(),
            Some(_) => true,
        };
        Decision::answered(
            self.decision == "DECISION_PERMIT" && !obligated,
            self.deny_reason.as_ref(),
        )
    }
}

/// Pair the platform's answers with the resources asked, by
/// `ephemeralId`: one answered twice differently is a deny (the first
/// reason kept), an answer for nothing asked is ignored. A resource asked
/// and not answered, or answered neither permit nor deny (an unset
/// decision, or fields under other names), is an error: no decision, not
/// a deny, so a response the node can't read fails as unavailable instead
/// of refusing everyone as not entitled.
fn pair_resource_decisions(asked: &[&String], answers: &[ResourceDecision]) -> Result<Decisions> {
    let mut decisions: Decisions = asked
        .iter()
        .map(|id| ((*id).clone(), Decision::DENY))
        .collect();
    let mut answered = std::collections::HashSet::new();
    for a in answers {
        let Some(slot) = decisions.get_mut(&a.ephemeral_resource_id) else {
            continue;
        };
        anyhow::ensure!(
            matches!(a.decision.as_str(), "DECISION_PERMIT" | "DECISION_DENY"),
            "the platform answered a resource with no decision"
        );
        let answer = a.answer();
        // The first answer, or a later deny over a permit.
        if answered.insert(a.ephemeral_resource_id.clone()) || (slot.permit && !answer.permit) {
            *slot = answer;
        }
    }
    anyhow::ensure!(
        answered.len() == decisions.len(),
        "the platform answered {} of {} resources",
        answered.len(),
        decisions.len()
    );
    Ok(decisions)
}

impl DecisionProvider for ConnectAuthzClient {
    async fn decide(&self, req: DecisionRequest) -> Result<Decisions> {
        let url = format!(
            "{}/authorization.v2.AuthorizationService/GetDecisionMultiResource",
            self.endpoint
        );
        let mut ids = std::collections::HashSet::new();
        for (id, _) in &req.resources {
            anyhow::ensure!(ids.insert(id), "two resources share an ephemeralId");
        }
        // A resource with no attribute value is denied here, never sent.
        let (asked, unnamed): (Vec<_>, Vec<_>) =
            req.resources.iter().partition(|(_, fqns)| !fqns.is_empty());
        let mut decisions: Decisions = unnamed
            .into_iter()
            .map(|(id, _)| (id.clone(), Decision::DENY))
            .collect();
        if asked.is_empty() {
            return Ok(decisions);
        }
        let req = DecisionRequest {
            resources: asked.into_iter().cloned().collect(),
            ..req
        };
        let body = self.build_request(&req)?;

        let mut http_req = self
            .http
            .post(&url)
            .header("Content-Type", "application/json")
            .json(&body);
        if let Some(token) = self.bearer().await? {
            http_req = http_req.bearer_auth(token);
        }

        let resp = http_req
            .send()
            .await
            .with_context(|| format!("authorization POST {url}"))?;
        if !resp.status().is_success() {
            // Its body isn't logged: it may echo the request's claims.
            let status = resp.status();
            warn!(%status, "authorization service rejected decision request");
            anyhow::bail!("authorization service returned {status}");
        }
        let parsed: MultiResourceResponse = resp
            .json()
            .await
            .context("authorization response JSON parse")?;
        let asked: Vec<&String> = req.resources.iter().map(|(id, _)| id).collect();
        decisions.extend(pair_resource_decisions(&asked, &parsed.resource_decisions)?);
        Ok(decisions)
    }
}

async fn service_bearer(
    http: &reqwest::Client,
    credential: &ServiceCredential,
    cache: &tokio::sync::Mutex<Option<CachedToken>>,
) -> Result<Option<String>> {
    let (token_url, client_id, client_secret) = match credential {
        ServiceCredential::None => return Ok(None),
        ServiceCredential::Static(token) => return Ok(Some(token.clone())),
        ServiceCredential::ClientCredentials {
            token_url,
            client_id,
            client_secret,
        } => (token_url, client_id, client_secret),
    };

    let mut cache = cache.lock().await;
    if let Some(cached) = cache.as_ref()
        && std::time::Instant::now() < cached.expires_at
    {
        return Ok(Some(cached.token.clone()));
    }

    let resp = http
        .post(token_url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
        .send()
        .await
        .with_context(|| format!("token POST {token_url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        anyhow::bail!("token endpoint returned {status}");
    }
    let parsed: TokenResponse = resp.json().await.context("token JSON parse")?;
    let ttl = std::time::Duration::from_secs(parsed.expires_in.max(120));
    let expires_at = std::time::Instant::now() + ttl.saturating_sub(TOKEN_REFRESH_MARGIN);
    let token = parsed.access_token.clone();
    *cache = Some(CachedToken {
        token: parsed.access_token,
        expires_at,
    });
    tracing::info!(
        ttl_secs = ttl.as_secs(),
        "Minted service token via client_credentials"
    );
    Ok(Some(token))
}

/// AuthZEN Access Evaluations client. `endpoint` is the PDP base URL.
pub struct AuthZenClient {
    endpoint: String,
    credential: ServiceCredential,
    http: reqwest::Client,
    token_cache: tokio::sync::Mutex<Option<CachedToken>>,
    /// Process-lifetime cache of `access_evaluations_endpoint`. A PDP that
    /// rotates the URL fails closed until restart.
    evaluations_url: tokio::sync::Mutex<Option<String>>,
}

impl AuthZenClient {
    pub fn new(endpoint: String, credential: ServiceCredential) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            credential,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest client"),
            token_cache: tokio::sync::Mutex::new(None),
            evaluations_url: tokio::sync::Mutex::new(None),
        }
    }

    async fn bearer(&self) -> Result<Option<String>> {
        service_bearer(&self.http, &self.credential, &self.token_cache).await
    }

    async fn evaluations_endpoint(&self) -> Result<String> {
        {
            let cached = self.evaluations_url.lock().await;
            if let Some(url) = cached.as_ref() {
                return Ok(url.clone());
            }
        }
        let well_known = format!("{}/.well-known/authzen-configuration", self.endpoint);
        let resp = self
            .http
            .get(&well_known)
            .send()
            .await
            .with_context(|| format!("AuthZEN discovery GET {well_known}"))?;
        if !resp.status().is_success() {
            anyhow::bail!("AuthZEN discovery returned {}", resp.status());
        }
        let disc: AuthzenDiscovery = resp.json().await.context("AuthZEN discovery JSON")?;
        let url = disc
            .access_evaluations_endpoint
            .filter(|s| !s.is_empty())
            .context("discovery missing access_evaluations_endpoint")?;
        // The service CWT is posted to this URL, so it must stay on the
        // configured PDP's origin; a spoofed or misconfigured discovery
        // document is an error, not a redirect.
        anyhow::ensure!(
            same_origin(&url, &self.endpoint),
            "discovered access_evaluations_endpoint {url} is not on {}",
            self.endpoint
        );
        anyhow::ensure!(
            https_or_loopback(&url),
            "discovered access_evaluations_endpoint {url} is not https"
        );
        *self.evaluations_url.lock().await = Some(url.clone());
        Ok(url)
    }
}

/// The facade's per-request evaluation limit (arkavo-rs `MAX_EVALUATIONS`).
pub(crate) const MAX_EVALUATIONS: usize = 500;

/// https, or plain http only to a loopback host (tests, local sidecars).
fn https_or_loopback(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else {
        return false;
    };
    match u.scheme() {
        "https" => true,
        "http" => u.host_str().is_some_and(|h| {
            h == "localhost"
                || h.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }),
        _ => false,
    }
}

/// Whether `url` has the same scheme, host and port as `base`.
fn same_origin(url: &str, base: &str) -> bool {
    match (reqwest::Url::parse(url), reqwest::Url::parse(base)) {
        (Ok(u), Ok(b)) => {
            u.scheme() == b.scheme()
                && u.host_str() == b.host_str()
                && u.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

#[derive(Deserialize)]
struct AuthzenDiscovery {
    #[serde(default)]
    access_evaluations_endpoint: Option<String>,
}

#[derive(Deserialize)]
struct EvaluationsResponse {
    #[serde(default)]
    evaluations: Vec<EvaluationEntry>,
}

#[derive(Deserialize)]
struct EvaluationEntry {
    #[serde(default)]
    decision: bool,
    #[serde(default)]
    context: Option<Value>,
}

impl DecisionProvider for AuthZenClient {
    async fn decide(&self, req: DecisionRequest) -> Result<Decisions> {
        if req.resources.is_empty() {
            return Ok(HashMap::new());
        }
        let url = self.evaluations_endpoint().await?;
        // The facade refuses more than MAX_EVALUATIONS per request, so a
        // large group is decided in batches and merged.
        let mut decisions = HashMap::with_capacity(req.resources.len());
        for chunk in req.resources.chunks(MAX_EVALUATIONS) {
            let part = DecisionRequest {
                chain: req.chain.clone(),
                action: req.action.clone(),
                resource_type: req.resource_type,
                resources: chunk.to_vec(),
            };
            decisions.extend(self.decide_batch(&url, &part).await?);
        }
        Ok(decisions)
    }
}

impl AuthZenClient {
    async fn decide_batch(&self, url: &str, req: &DecisionRequest) -> Result<Decisions> {
        let body = build_authzen_request(req)?;

        let mut http_req = self
            .http
            .post(url)
            .header("Content-Type", "application/json")
            .json(&body);
        if let Some(token) = self.bearer().await? {
            http_req = http_req.bearer_auth(token);
        }

        let resp = http_req
            .send()
            .await
            .with_context(|| format!("AuthZEN POST {url}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            warn!(%status, "AuthZEN evaluations rejected");
            anyhow::bail!("AuthZEN evaluations returned {status}");
        }
        let parsed: EvaluationsResponse = resp.json().await.context("AuthZEN response JSON")?;
        map_evaluations(&req.resources, &parsed.evaluations)
    }
}

pub(crate) fn build_authzen_request(req: &DecisionRequest) -> Result<Value> {
    let pe = req
        .chain
        .iter()
        .find(|e| e.is_subject())
        .context("decision request has no subject entity")?;
    anyhow::ensure!(
        !req.resources.is_empty(),
        "empty resources must not be posted"
    );

    let devices: Vec<&ChainEntity> = req
        .chain
        .iter()
        .filter(|e| e.kind == EntityKind::Device)
        .collect();
    let environment = req.chain.iter().find(|e| e.kind == EntityKind::Environment);

    let mut context = Map::new();
    match devices.len() {
        0 => {}
        1 => {
            context.insert("device".into(), allowlist_device(devices[0]));
        }
        _ => {
            context.insert(
                "devices".into(),
                Value::Array(devices.iter().map(|d| allowlist_device(d)).collect()),
            );
        }
    }
    if let Some(env) = environment {
        context.insert("environment".into(), allowlist_environment(&env.claims));
    }
    context.insert("pep".into(), json!({ "fulfillable_obligation_fqns": [] }));

    Ok(json!({
        "subject": authzen_subject(pe),
        "action": { "name": req.action },
        "context": context,
        "evaluations": req.resources.iter().map(|(id, fqns)| json!({
            "resource": {
                "type": req.resource_type.as_str(),
                "id": id,
                "properties": { "attribute_value_fqns": fqns },
            }
        })).collect::<Vec<_>>(),
        "options": { "evaluations_semantic": "execute_all" },
    }))
}

fn authzen_subject(pe: &ChainEntity) -> Value {
    let mut properties = Map::new();
    insert_claim(&mut properties, &pe.claims, "iss");
    insert_claim(&mut properties, &pe.claims, "email");
    insert_claim(&mut properties, &pe.claims, "email_verified");
    insert_claim(&mut properties, &pe.claims, "idp");
    insert_claim(&mut properties, &pe.claims, "arkavo_account_id");
    insert_claim(&mut properties, &pe.claims, "arkavo_roles");
    insert_claim(&mut properties, &pe.claims, "arkavo_entitlements");
    insert_claim(&mut properties, &pe.claims, "client_id");
    if let Some(p) = pe.claims.get("arkavo_patreon") {
        properties.insert("arkavo_patreon".into(), sanitize_patreon(p));
    }
    json!({
        "type": "identity",
        "id": pe.claims.get("sub").cloned().unwrap_or(Value::Null),
        "properties": properties,
    })
}

fn insert_claim(out: &mut Map<String, Value>, claims: &Value, key: &str) {
    if let Some(v) = claims.get(key) {
        out.insert(key.into(), v.clone());
    }
}

/// A device as the PDP gets it: `sub`, `iss`, `aud` and `kid`, plus its
/// DeviceCheck CWT as `token` when the chain holds one. arks verifies the
/// token and forwards the device only with it (arkavo-rs#97); a device
/// without one is dropped, never sent on as an unbound claims device.
fn allowlist_device(device: &ChainEntity) -> Value {
    let claims = &device.claims;
    let mut out = json!({
        "sub": claims.get("sub").and_then(Value::as_str).unwrap_or(""),
        "iss": claims.get("iss").and_then(Value::as_str).unwrap_or(""),
        "aud": claims.get("aud").and_then(Value::as_str).unwrap_or(""),
        "kid": claims.get("kid").and_then(Value::as_str).unwrap_or(""),
    });
    if let Some(token) = &device.token {
        out["token"] = Value::String(token.clone());
    }
    out
}

fn allowlist_environment(claims: &Value) -> Value {
    let mut out = Map::new();
    if let Some(map) = claims.as_object() {
        if let Some(r) = map.get("region") {
            out.insert("region".into(), r.clone());
        }
        if let Some(k) = map.get("kind") {
            out.insert("kind".into(), k.clone());
        }
    }
    Value::Object(out)
}

/// Fields of `arkavo_patreon` that may reach the PDP: an allowlist, so
/// anything an issuer adds later (tokens, e-mail) is dropped. Mirrors the
/// facade's `cwt_subject::sanitize_patreon`.
const PATREON_ALLOWED: [&str; 5] = [
    "role",
    "patreon_user_id",
    "memberships",
    "verified_at",
    "cache_expires_at",
];

fn sanitize_patreon(p: &Value) -> Value {
    let Some(obj) = p.as_object() else {
        return Value::Object(Map::new());
    };
    let mut out = Map::new();
    for k in PATREON_ALLOWED {
        if let Some(v) = obj.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    // Only a creator may carry campaign_id.
    if obj.get("role").and_then(Value::as_str) == Some("creator")
        && let Some(v) = obj.get("campaign_id")
    {
        out.insert("campaign_id".into(), v.clone());
    }
    Value::Object(out)
}

fn required_obligations_nonempty(context: Option<&Value>) -> bool {
    match context
        .and_then(|c| c.get("obligations"))
        .and_then(|o| o.get("required"))
    {
        None => false,
        Some(Value::Array(a)) => !a.is_empty(),
        // Present and not an empty array (string, object, bool, …) → fail closed.
        Some(_) => true,
    }
}

pub(crate) fn evaluation_entitled(decision: bool, context: Option<&Value>) -> bool {
    decision && !required_obligations_nonempty(context)
}

/// AuthZEN answers evaluations in request order and does not echo resource
/// ids, so the only safe pairing is one-to-one by position: any count
/// mismatch fails the whole batch (→ `unavailable`, nothing entitled)
/// rather than stamping a decision on the wrong hash.
fn map_evaluations(
    resources: &[(String, Vec<String>)],
    evaluations: &[EvaluationEntry],
) -> Result<Decisions> {
    anyhow::ensure!(
        evaluations.len() == resources.len(),
        "AuthZEN returned {} evaluations for {} resources",
        evaluations.len(),
        resources.len()
    );
    Ok(resources
        .iter()
        .zip(evaluations)
        .map(|((id, _), e)| {
            let reason = e.context.as_ref().and_then(|c| c.get("reason"));
            (
                id.clone(),
                Decision::answered(evaluation_entitled(e.decision, e.context.as_ref()), reason),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Denies every resource.
    struct DenyAll;

    impl DecisionProvider for DenyAll {
        async fn decide(&self, req: DecisionRequest) -> Result<Decisions> {
            Ok(req
                .resources
                .into_iter()
                .map(|(id, _)| (id, Decision::DENY))
                .collect())
        }
    }

    fn pe(token: &str) -> ChainEntity {
        ChainEntity {
            kind: EntityKind::Subject,
            token: Some(token.to_string()),
            claims: json!({
                "patreon_user_id": "p-1",
                "sub": "arkavo:u1",
                "iss": "https://identity.test",
                "arkavo_patreon": { "role": "patron", "patreon_user_id": "p-1" },
            }),
        }
    }

    /// The shared provider reaches the provider inside it, by either trait
    /// (it used to call itself until the stack overflowed).
    #[tokio::test]
    async fn shared_provider_delegates_to_the_inner_one() {
        let req = || DecisionRequest {
            chain: vec![],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("r1".into(), vec![])],
        };
        let shared: SharedDecisionProvider = Arc::new(DenyAll);
        let d = shared.decide(req()).await.unwrap();
        assert_eq!(d.get("r1"), Some(&Decision::DENY));
        let d = shared.decide_dyn(req()).await.unwrap();
        assert_eq!(d.get("r1"), Some(&Decision::DENY));
    }

    fn client(mode: EntityMode) -> ConnectAuthzClient {
        ConnectAuthzClient::new(
            "https://platform.test".into(),
            ServiceCredential::None,
            mode,
        )
    }

    #[test]
    fn claims_mode_sends_subject_claims_chain() {
        // The contract-verified default: the PE travels as Entity_Claims
        // carrying the identifiers the Patreon ERS resolves
        // (patreon_user_id / email), wrapped as an Any Struct.
        let req = DecisionRequest {
            chain: vec![pe("tok-abc")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![(
                "hash1".into(),
                vec!["https://p.example/attr/tier/value/gold".into()],
            )],
        };
        let body = client(EntityMode::Claims).build_request(&req).unwrap();
        let entities = body["entityIdentifier"]["entityChain"]["entities"]
            .as_array()
            .unwrap();
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0]["category"], "CATEGORY_SUBJECT");
        assert_eq!(
            entities[0]["claims"]["@type"],
            "type.googleapis.com/google.protobuf.Struct"
        );
        assert_eq!(entities[0]["claims"]["value"]["patreon_user_id"], "p-1");
        assert_eq!(body["action"]["name"], "read");
        assert_eq!(body["resources"][0]["ephemeralId"], "hash1");
        assert_eq!(
            body["resources"][0]["attributeValues"]["fqns"][0],
            "https://p.example/attr/tier/value/gold"
        );
    }

    /// The person as the facade forwards it upstream: only the claims the
    /// platform reads, `arkavo_patreon` allowlisted (no tokens, and
    /// `campaign_id` only for a creator), `patreon_user_id` from it, and the
    /// entitlements the platform's sources own.
    #[test]
    fn the_person_goes_as_the_facade_sends_it() {
        let creator = "550e8400-e29b-41d4-a716-446655440000";
        let mut person = pe("tok");
        person.claims = json!({
            "sub": "arkavo:u1",
            "iss": "https://identity.test",
            "arkavo_account_id": "acct-1",
            "email": "a@example.com",
            "email_verified": true,
            "idp": "apple",
            "arkavo_roles": ["creator"],
            "client_id": "app",
            "patreon_user_id": "top-level",
            "arkavo_patreon": {
                "role": "patron",
                "patreon_user_id": "p-1",
                "memberships": [{"campaign_id": "7", "tier": "gold"}],
                "campaign_id": "7",
                "access_token": "oauth-secret",
            },
            "arkavo_entitlements": [
                "https://patreon.arkavo.com/attr/campaign/value/7",
                "HTTPS://PATREON.ARKAVO.COM/ATTR/CAMPAIGN/VALUE/7",
                "https://patreon.arkavo.com/attr/campaign-tier/value/7_gold-1",
                "https://patreon.arkavo.com/attr/arkavo-creator/value/publish",
                format!("https://arkavo.net/attr/creator/value/{creator}"),
                "https://arkavo.net/attr/creator/value/not-a-uuid",
                "https://patreon.arkavo.com/attr/campaign/value/x7",
                "https://example.com/attr/other/value/v",
            ],
        });
        let body = client(EntityMode::Claims)
            .build_request(&DecisionRequest {
                chain: vec![person],
                action: "read".into(),
                resource_type: ResourceType::CatalogItem,
                resources: vec![("h".into(), vec!["https://x.example/attr/a/value/b".into()])],
            })
            .unwrap();
        assert_eq!(
            body["entityIdentifier"]["entityChain"]["entities"][0]["claims"]["value"],
            json!({
                "sub": "arkavo:u1",
                "iss": "https://identity.test",
                "arkavo_account_id": "acct-1",
                "email": "a@example.com",
                "patreon_user_id": "p-1",
                "arkavo_patreon": {
                    "role": "patron",
                    "patreon_user_id": "p-1",
                    "memberships": [{"campaign_id": "7", "tier": "gold"}],
                },
                "arkavo_entitlements": [
                    "https://patreon.arkavo.com/attr/campaign/value/7",
                    "https://patreon.arkavo.com/attr/campaign-tier/value/7_gold-1",
                    "https://patreon.arkavo.com/attr/arkavo-creator/value/publish",
                    format!("https://arkavo.net/attr/creator/value/{creator}"),
                ],
            })
        );
        assert_eq!(body["fulfillableObligationFqns"], json!([]));

        // A creator keeps its campaign_id.
        let mut creator_pe = pe("tok");
        creator_pe.claims["arkavo_patreon"] = json!({"role": "creator", "campaign_id": "7"});
        let value = platform_person(&creator_pe);
        assert_eq!(
            value["arkavo_patreon"],
            json!({"role": "creator", "campaign_id": "7"})
        );
        assert!(
            value.get("patreon_user_id").is_none(),
            "only from arkavo_patreon"
        );
    }

    #[test]
    fn entitlements_over_the_cap_are_not_forwarded() {
        let many: Vec<String> = (0..=MAX_FORWARDED_ENTITLEMENTS)
            .map(|i| format!("https://patreon.arkavo.com/attr/campaign/value/{i}"))
            .collect();
        assert_eq!(
            forwarded_entitlements(&json!(many)),
            Err(MAX_FORWARDED_ENTITLEMENTS + 1)
        );
        let mut person = pe("tok");
        person.claims["arkavo_entitlements"] = json!(many);
        assert!(
            platform_person(&person)
                .get("arkavo_entitlements")
                .is_none()
        );
        assert_eq!(forwarded_entitlements(&json!([])), Ok(None));
        assert_eq!(forwarded_entitlements(&json!("not a list")), Ok(None));
    }

    /// A device goes as its DeviceCheck token alone; one without a token
    /// isn't sent; the environment keeps only `region` and `kind`.
    #[test]
    fn a_device_goes_as_its_token_alone() {
        let device = |token: Option<&str>| ChainEntity {
            kind: EntityKind::Device,
            token: token.map(str::to_string),
            claims: json!({"sub": "arkavo:u1", "iss": "i", "aud": "arkavo:devicecheck", "kid": "k"}),
        };
        let chain = vec![
            pe("pe-tok"),
            device(Some("dev-1")),
            device(None),
            device(Some("dev-2")),
            ChainEntity {
                kind: EntityKind::Environment,
                token: None,
                claims: json!({"region": "us-east-1", "kind": "aws", "extra": 1}),
            },
        ];
        let body = client(EntityMode::Claims)
            .build_request(&DecisionRequest {
                chain,
                action: "publish".into(),
                resource_type: ResourceType::Publisher,
                resources: vec![("u1".into(), vec!["https://x.example/attr/a/value/b".into()])],
            })
            .unwrap();
        let entities = &body["entityIdentifier"]["entityChain"]["entities"];
        let claims = |i: usize| entities[i]["claims"]["value"].clone();
        assert_eq!(entities.as_array().unwrap().len(), 4);
        for (i, id) in ["e0", "e1", "e2", "e3"].iter().enumerate() {
            assert_eq!(entities[i]["ephemeralId"], *id);
        }
        assert_eq!(entities[0]["category"], "CATEGORY_SUBJECT");
        assert_eq!(claims(1), json!({"arkavo_device_token": "dev-1"}));
        assert_eq!(claims(2), json!({"arkavo_device_token": "dev-2"}));
        assert_eq!(claims(3), json!({"region": "us-east-1", "kind": "aws"}));
        for i in 1..4 {
            assert_eq!(entities[i]["category"], "CATEGORY_ENVIRONMENT");
        }
    }

    fn answer(id: &str, decision: &str, extra: Value) -> ResourceDecision {
        let mut v = json!({"ephemeralResourceId": id, "decision": decision});
        if let (Some(v), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
            v.extend(extra.clone());
        }
        serde_json::from_value(v).unwrap()
    }

    /// A permit only as `DECISION_PERMIT` with no obligation; a deny keeps
    /// the platform's reason; a second answer that denies is a deny.
    #[test]
    fn answers_pair_with_what_was_asked() {
        let ids: Vec<String> = ["a", "b", "c", "d", "e"].map(String::from).into();
        let asked: Vec<&String> = ids.iter().collect();
        let d = pair_resource_decisions(
            &asked,
            &[
                answer("a", "DECISION_PERMIT", json!({})),
                answer(
                    "b",
                    "DECISION_PERMIT",
                    json!({"requiredObligations": ["https://o.example/obl/x/value/y"]}),
                ),
                answer(
                    "c",
                    "DECISION_DENY",
                    json!({"denyReason": "patreon_membership"}),
                ),
                answer("d", "DECISION_DENY", json!({"denyReason": "something new"})),
                answer("e", "DECISION_PERMIT", json!({"requiredObligations": []})),
                answer("e", "DECISION_DENY", json!({})),
                answer("zz", "DECISION_PERMIT", json!({})),
            ],
        )
        .unwrap();
        assert_eq!(d["a"], Decision::PERMIT);
        assert_eq!(d["b"], Decision::DENY);
        assert_eq!(
            d["c"],
            Decision {
                permit: false,
                reason: Some(DenyReason::PatreonMembership)
            }
        );
        assert_eq!(d["d"].reason, Some(DenyReason::Denied));
        assert_eq!(d["e"], Decision::DENY);
        assert!(!d.contains_key("zz"));
        // A permit carries no reason.
        let d = pair_resource_decisions(
            &asked[..1],
            &[answer(
                "a",
                "DECISION_PERMIT",
                json!({"denyReason": "denied"}),
            )],
        )
        .unwrap();
        assert_eq!(d["a"], Decision::PERMIT);
    }

    /// A response the node can't read is no decision, never a deny: a
    /// resource left unanswered, an empty response, an answer with no
    /// decision or under another id.
    #[test]
    fn an_unanswered_resource_is_no_decision() {
        let ids: Vec<String> = ["a", "b"].map(String::from).into();
        let asked: Vec<&String> = ids.iter().collect();
        let deny = |id| answer(id, "DECISION_DENY", json!({}));
        for (why, answers) in [
            ("one unanswered", vec![deny("a")]),
            ("nothing back", vec![]),
            ("another id", vec![deny("a"), deny("zz")]),
            (
                "no decision",
                vec![deny("a"), answer("b", "", json!({"denyReason": "denied"}))],
            ),
            (
                "unspecified",
                vec![deny("a"), answer("b", "DECISION_UNSPECIFIED", json!({}))],
            ),
        ] {
            assert!(pair_resource_decisions(&asked, &answers).is_err(), "{why}");
        }
        let missing: ResourceDecision = serde_json::from_value(json!({"resourceId": "b"})).unwrap();
        assert!(pair_resource_decisions(&asked, &[deny("a"), missing]).is_err());
        assert!(pair_resource_decisions(&asked, &[deny("a"), deny("b")]).is_ok());
    }

    /// One request to the platform: only the resources with an attribute
    /// value, never two with one `ephemeralId`; its error never carries
    /// the platform's body.
    #[tokio::test]
    async fn the_direct_client_asks_only_named_resources() {
        use axum::routing::post;
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200));
        let app = {
            let seen = seen.clone();
            let status = status.clone();
            axum::Router::new().route(
                "/authorization.v2.AuthorizationService/GetDecisionMultiResource",
                post(move |axum::Json(body): axum::Json<Value>| {
                    let seen = seen.clone();
                    let status = status.load(std::sync::atomic::Ordering::SeqCst);
                    async move {
                        use axum::response::IntoResponse;
                        seen.lock().unwrap().push(body.clone());
                        let decisions: Vec<Value> = body["resources"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|r| {
                                json!({
                                    "ephemeralResourceId": r["ephemeralId"],
                                    "decision": "DECISION_PERMIT",
                                })
                            })
                            .collect();
                        (
                            axum::http::StatusCode::from_u16(status).unwrap(),
                            axum::Json(json!({
                                "resourceDecisions": decisions,
                                "echo": "a@example.com",
                            })),
                        )
                            .into_response()
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = ConnectAuthzClient::new(base, ServiceCredential::None, EntityMode::Claims);
        let req = |resources: Vec<(&str, Vec<&str>)>| DecisionRequest {
            chain: vec![pe("tok")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: resources
                .into_iter()
                .map(|(id, fqns)| (id.to_string(), fqns.into_iter().map(String::from).collect()))
                .collect(),
        };
        let fqn = "https://x.example/attr/a/value/b";

        let d = client
            .decide(req(vec![("named", vec![fqn]), ("unnamed", vec![])]))
            .await
            .unwrap();
        assert_eq!(d["named"], Decision::PERMIT);
        assert_eq!(d["unnamed"], Decision::DENY);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(
                seen[0]["resources"],
                json!([{"ephemeralId": "named", "attributeValues": {"fqns": [fqn]}}])
            );
        }

        // Nothing named: nothing asked.
        let d = client.decide(req(vec![("unnamed", vec![])])).await.unwrap();
        assert_eq!(d["unnamed"], Decision::DENY);
        assert_eq!(seen.lock().unwrap().len(), 1);

        assert!(
            client
                .decide(req(vec![("same", vec![fqn]), ("same", vec![fqn])]))
                .await
                .is_err()
        );
        assert_eq!(seen.lock().unwrap().len(), 1);

        status.store(403, std::sync::atomic::Ordering::SeqCst);
        let err = client
            .decide(req(vec![("named", vec![fqn])]))
            .await
            .unwrap_err();
        assert!(!format!("{err:#}").contains("example.com"), "{err:#}");
    }

    #[test]
    fn the_facade_reason_comes_through() {
        let res = vec![("a".to_string(), vec![]), ("b".to_string(), vec![])];
        let entry = |decision: bool, context: Value| EvaluationEntry {
            decision,
            context: Some(context),
        };
        let d = map_evaluations(
            &res,
            &[
                entry(false, json!({"reason": "subscription_available"})),
                entry(true, json!({"reason": "denied"})),
            ],
        )
        .unwrap();
        assert_eq!(d["a"].reason, Some(DenyReason::SubscriptionAvailable));
        assert_eq!(d["b"], Decision::PERMIT);
        let d = map_evaluations(&res[..1], &[entry(false, json!({}))]).unwrap();
        assert_eq!(d["a"], Decision::DENY);
    }

    #[test]
    fn token_mode_uses_token_identifier() {
        let req = DecisionRequest {
            chain: vec![pe("tok-abc")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("hash1".into(), vec![])],
        };
        let body = client(EntityMode::Token).build_request(&req).unwrap();
        assert_eq!(body["entityIdentifier"]["token"]["jwt"], "tok-abc");
        assert!(body["entityIdentifier"]["entityChain"].is_null());
    }

    #[test]
    fn token_mode_drops_npes_rather_than_burying_them() {
        // Token mode cannot represent NPEs; they must never be smuggled in
        // a shape the ERS would silently fail to resolve.
        let req = DecisionRequest {
            chain: vec![
                pe("pe-tok"),
                ChainEntity {
                    kind: EntityKind::Environment,
                    token: None,
                    claims: json!({ "region": "us-east-1" }),
                },
            ],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("r".into(), vec![])],
        };
        let body = client(EntityMode::Token).build_request(&req).unwrap();
        assert_eq!(body["entityIdentifier"]["token"]["jwt"], "pe-tok");
        assert!(body["entityIdentifier"]["entityChain"].is_null());
    }

    #[test]
    fn request_without_subject_is_an_error() {
        let req = DecisionRequest {
            chain: vec![ChainEntity {
                kind: EntityKind::Environment,
                token: None,
                claims: json!({}),
            }],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![],
        };
        assert!(client(EntityMode::Claims).build_request(&req).is_err());
    }

    #[test]
    fn chain_with_npes_uses_entity_chain() {
        let req = DecisionRequest {
            chain: vec![
                pe("pe-tok"),
                ChainEntity {
                    kind: EntityKind::Device,
                    token: Some("npe-tok".into()),
                    claims: json!({ "sub": "arkavo:u1", "kind": "ios-app" }),
                },
                ChainEntity {
                    kind: EntityKind::Environment,
                    token: None,
                    claims: json!({ "region": "us-east-1" }),
                },
            ],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("r".into(), vec![])],
        };
        let body = client(EntityMode::Claims).build_request(&req).unwrap();
        let entities = body["entityIdentifier"]["entityChain"]["entities"]
            .as_array()
            .unwrap();
        assert_eq!(entities.len(), 3);
        assert_eq!(entities[0]["category"], "CATEGORY_SUBJECT");
        assert_eq!(entities[1]["category"], "CATEGORY_ENVIRONMENT");
        assert_eq!(entities[2]["claims"]["value"]["region"], "us-east-1");
    }

    /// Token endpoint stub counting mints; returns a 1h token.
    async fn spawn_token_endpoint(counter: std::sync::Arc<std::sync::atomic::AtomicU32>) -> String {
        use axum::routing::post;
        let app = axum::Router::new().route(
            "/oauth/token",
            post(move || {
                let counter = std::sync::Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    axum::Json(serde_json::json!({
                        "access_token": "svc-token-1",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/oauth/token")
    }

    #[tokio::test]
    async fn client_credentials_mints_and_caches() {
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let token_url = spawn_token_endpoint(std::sync::Arc::clone(&counter)).await;
        let client = ConnectAuthzClient::new(
            "https://platform.test".into(),
            ServiceCredential::ClientCredentials {
                token_url,
                client_id: "catalog-node".into(),
                client_secret: "s3cret".into(),
            },
            EntityMode::Claims,
        );

        for _ in 0..3 {
            let tok = client.bearer().await.unwrap();
            assert_eq!(tok.as_deref(), Some("svc-token-1"));
        }
        // 3600s token with 60s margin: one mint serves all three calls.
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn static_and_none_credentials() {
        let c = ConnectAuthzClient::new(
            "https://p.test".into(),
            ServiceCredential::Static("fixed".into()),
            EntityMode::Claims,
        );
        assert_eq!(c.bearer().await.unwrap().as_deref(), Some("fixed"));

        let c = ConnectAuthzClient::new(
            "https://p.test".into(),
            ServiceCredential::None,
            EntityMode::Claims,
        );
        assert!(c.bearer().await.unwrap().is_none());
    }

    fn device(sub: &str, kid: &str) -> ChainEntity {
        ChainEntity {
            kind: EntityKind::Device,
            token: Some("device-cwt".into()),
            claims: json!({
                "sub": sub,
                "iss": "https://identity.arkavo.net",
                "aud": "arkavo:devicecheck",
                "kid": kid,
                "email": "dropped@example.com",
            }),
        }
    }

    #[test]
    fn authzen_request_two_devices_and_environment_allowlist() {
        let req = DecisionRequest {
            chain: vec![
                pe("pe-cwt"),
                device("550e8400-e29b-41d4-a716-446655440000", "cGhvbmUta2lk"),
                device("550e8400-e29b-41d4-a716-446655440000", "d2F0Y2gta2lk"),
                ChainEntity {
                    kind: EntityKind::Environment,
                    token: None,
                    claims: json!({
                        "region": "us-east-1",
                        "kind": "environment",
                        "sub": "injected",
                        "email": "x@y.z",
                    }),
                },
            ],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![(
                "aa".repeat(32),
                vec!["https://p.example/attr/tier/value/gold".into()],
            )],
        };
        let body = build_authzen_request(&req).unwrap();
        assert_eq!(body["subject"]["type"], "identity");
        assert_eq!(body["subject"]["id"], "arkavo:u1");
        assert_eq!(
            body["subject"]["properties"]["iss"],
            "https://identity.test"
        );
        assert!(body["context"].get("device").is_none());
        let devices = body["context"]["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0]["kid"], "cGhvbmUta2lk");
        assert_eq!(devices[1]["kid"], "d2F0Y2gta2lk");
        assert_eq!(devices[0]["token"], "device-cwt");
        assert_eq!(devices[1]["token"], "device-cwt");
        assert!(devices[0].get("email").is_none());
        let env = body["context"]["environment"].as_object().unwrap();
        assert_eq!(env["region"], "us-east-1");
        assert_eq!(env["kind"], "environment");
        assert_eq!(env.len(), 2);
        assert_eq!(
            body["context"]["pep"]["fulfillable_obligation_fqns"],
            json!([])
        );
        assert_eq!(body["options"]["evaluations_semantic"], "execute_all");
        assert_eq!(body["evaluations"][0]["resource"]["type"], "catalog_item");
        assert_eq!(body["evaluations"][0]["resource"]["id"], "aa".repeat(32));
        assert_eq!(body["action"]["name"], "read");
    }

    #[test]
    fn authzen_one_device_uses_context_device() {
        let req = DecisionRequest {
            chain: vec![pe("pe-cwt"), device("arkavo:u1", "cGhvbmUta2lk")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("r".into(), vec![])],
        };
        let body = build_authzen_request(&req).unwrap();
        assert!(body["context"].get("devices").is_none());
        assert_eq!(body["context"]["device"]["kid"], "cGhvbmUta2lk");
        assert_eq!(body["context"]["device"]["token"], "device-cwt");
    }

    /// A chain read back from a stored publish session has no tokens: its
    /// devices go without one, and arks drops them (arkavo-rs#97).
    #[test]
    fn authzen_device_without_a_token_has_no_token_field() {
        let mut stored = device("arkavo:u1", "cGhvbmUta2lk");
        stored.token = None;
        let req = DecisionRequest {
            chain: vec![pe("pe-cwt"), stored],
            action: "publish".into(),
            resource_type: ResourceType::Publisher,
            resources: vec![("arkavo:u1".into(), vec![])],
        };
        let body = build_authzen_request(&req).unwrap();
        let device = body["context"]["device"].as_object().unwrap();
        assert!(!device.contains_key("token"));
        assert_eq!(device.len(), 4);
    }

    #[test]
    fn authzen_zero_devices_omits_device_fields() {
        let req = DecisionRequest {
            chain: vec![pe("pe-cwt")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("r".into(), vec![])],
        };
        let body = build_authzen_request(&req).unwrap();
        assert!(body["context"].get("device").is_none());
        assert!(body["context"].get("devices").is_none());
    }

    #[test]
    fn permit_empty_obligations_is_entitled() {
        assert!(evaluation_entitled(
            true,
            Some(&json!({ "obligations": { "required": [] } }))
        ));
        assert!(evaluation_entitled(true, None));
    }

    #[test]
    fn permit_nonempty_obligations_is_not_entitled() {
        assert!(!evaluation_entitled(
            true,
            Some(&json!({ "obligations": { "required": ["https://example/attr/x"] } }))
        ));
        // Present but not an empty array → fail closed (confused-PDP / non-array).
        assert!(!evaluation_entitled(
            true,
            Some(&json!({ "obligations": { "required": "https://example/attr/x" } }))
        ));
        assert!(!evaluation_entitled(
            true,
            Some(&json!({ "obligations": { "required": { "fqn": "x" } } }))
        ));
    }

    #[test]
    fn decision_false_is_not_entitled() {
        assert!(!evaluation_entitled(
            false,
            Some(&json!({ "obligations": { "required": [] } }))
        ));
    }

    #[test]
    fn authzen_empty_resources_is_an_error() {
        let req = DecisionRequest {
            chain: vec![pe("pe-cwt")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![],
        };
        assert!(build_authzen_request(&req).is_err());
    }

    /// A PDP that answers `decision: true` for every evaluation and counts
    /// requests; its discovery document names `evaluations_url`.
    #[derive(Clone, Copy)]
    enum Pdp {
        Answers,
        OneShort,
        ServerError,
    }

    async fn spawn_pdp(
        evaluations_url: Option<String>,
        calls: std::sync::Arc<std::sync::atomic::AtomicU32>,
    ) -> String {
        spawn_pdp_as(evaluations_url, calls, Pdp::Answers).await
    }

    async fn spawn_pdp_as(
        evaluations_url: Option<String>,
        calls: std::sync::Arc<std::sync::atomic::AtomicU32>,
        mode: Pdp,
    ) -> String {
        use axum::routing::{get, post};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let eval = evaluations_url.unwrap_or_else(|| format!("{base}/access/v1/evaluations"));
        let app = axum::Router::new()
            .route(
                "/.well-known/authzen-configuration",
                get(move || {
                    let eval = eval.clone();
                    async move { axum::Json(json!({ "access_evaluations_endpoint": eval })) }
                }),
            )
            .route(
                "/access/v1/evaluations",
                post(move |axum::Json(body): axum::Json<Value>| {
                    let calls = std::sync::Arc::clone(&calls);
                    async move {
                        use axum::response::IntoResponse;
                        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let n = body["evaluations"].as_array().map_or(0, Vec::len);
                        assert!(n <= MAX_EVALUATIONS, "batch of {n}");
                        let answered = match mode {
                            Pdp::Answers => n,
                            Pdp::OneShort => n.saturating_sub(1),
                            Pdp::ServerError => {
                                return axum::http::StatusCode::BAD_GATEWAY.into_response();
                            }
                        };
                        axum::Json(json!({
                            "evaluations": (0..answered).map(|_| json!({ "decision": true })).collect::<Vec<_>>()
                        }))
                        .into_response()
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    fn many(n: usize) -> DecisionRequest {
        DecisionRequest {
            chain: vec![pe("tok")],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: (0..n).map(|i| (format!("h{i}"), vec![])).collect(),
        }
    }

    #[tokio::test]
    async fn large_groups_are_decided_in_batches() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let base = spawn_pdp(None, std::sync::Arc::clone(&calls)).await;
        let client = AuthZenClient::new(base, ServiceCredential::None);
        let d = client.decide(many(1_201)).await.unwrap();
        assert_eq!(d.len(), 1_201);
        assert!(d.values().all(|v| v.permit));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_discovered_endpoint_off_origin_is_refused() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let base = spawn_pdp(
            Some("https://evil.example/access/v1/evaluations".into()),
            std::sync::Arc::clone(&calls),
        )
        .await;
        let client = AuthZenClient::new(base, ServiceCredential::Static("svc".into()));
        assert!(client.decide(many(1)).await.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn origin_comparison() {
        assert!(same_origin("https://p.test/a", "https://p.test"));
        assert!(same_origin("https://p.test:443/a", "https://p.test"));
        assert!(!same_origin("http://p.test/a", "https://p.test"));
        assert!(!same_origin("https://p.test:8443/a", "https://p.test"));
        assert!(!same_origin("https://q.test/a", "https://p.test"));
        assert!(!same_origin("not a url", "https://p.test"));
    }

    /// The subject's `arkavo_entitlements` reach the decision as they are,
    /// next to the allowlisted `arkavo_patreon` (tdf-iroh-s3#51): the
    /// platform derives its entitlements from them (opentdf-platform#69).
    #[test]
    fn authzen_subject_forwards_the_entitlements_verbatim() {
        let entitlements = json!([
            "https://patreon.arkavo.com/attr/campaign/value/11111111",
            "https://patreon.arkavo.com/attr/campaign-tier/value/11111111_tier-42",
            "https://patreon.arkavo.com/attr/campaign-tier/value/11111111_gold",
            "https://patreon.arkavo.com/attr/arkavo-creator/value/publish",
        ]);
        let mut subject = pe("pe-cwt");
        subject.claims["arkavo_entitlements"] = entitlements.clone();
        subject.claims["arkavo_patreon"] = json!({
            "role": "creator",
            "campaign_id": "11111111",
            "access_token": "secret",
        });
        let req = DecisionRequest {
            chain: vec![subject],
            action: "read".into(),
            resource_type: ResourceType::CatalogItem,
            resources: vec![("r1".into(), vec![])],
        };
        let body = build_authzen_request(&req).unwrap();
        let properties = &body["subject"]["properties"];
        assert_eq!(properties["arkavo_entitlements"], entitlements);
        assert_eq!(properties["arkavo_patreon"]["campaign_id"], "11111111");
        assert!(properties["arkavo_patreon"].get("access_token").is_none());

        // A subject without the claim sends none.
        let req = DecisionRequest {
            chain: vec![pe("pe-cwt")],
            ..req
        };
        let body = build_authzen_request(&req).unwrap();
        assert!(
            body["subject"]["properties"]
                .get("arkavo_entitlements")
                .is_none()
        );
    }

    #[test]
    fn patreon_claim_is_allowlisted() {
        let p = json!({
            "role": "consumer",
            "patreon_user_id": "1",
            "campaign_id": "c",
            "memberships": [],
            "access_token": "secret",
        });
        let out = sanitize_patreon(&p);
        assert!(out.get("access_token").is_none());
        assert!(out.get("campaign_id").is_none());
        assert_eq!(out["patreon_user_id"], "1");
        let mut creator = p.clone();
        creator["role"] = json!("creator");
        assert_eq!(sanitize_patreon(&creator)["campaign_id"], "c");
        assert_eq!(sanitize_patreon(&json!("x")), json!({}));
    }

    #[tokio::test]
    async fn a_short_or_failed_answer_entitles_nothing() {
        for mode in [Pdp::OneShort, Pdp::ServerError] {
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let base = spawn_pdp_as(None, std::sync::Arc::clone(&calls), mode).await;
            let client = AuthZenClient::new(base, ServiceCredential::None);
            assert!(client.decide(many(3)).await.is_err());
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn evaluations_pair_one_to_one_or_not_at_all() {
        let res = vec![("a".to_string(), vec![]), ("b".to_string(), vec![])];
        let yes = || EvaluationEntry {
            decision: true,
            context: None,
        };
        let d = map_evaluations(&res, &[yes(), yes()]).unwrap();
        assert!(d["a"].permit && d["b"].permit);
        assert!(map_evaluations(&res, &[yes()]).is_err());
        assert!(map_evaluations(&res, &[yes(), yes(), yes()]).is_err());
    }

    #[test]
    fn discovered_endpoints_must_be_https_off_loopback() {
        assert!(https_or_loopback(
            "https://platform.arkavo.net/access/v1/evaluations"
        ));
        assert!(https_or_loopback("http://127.0.0.1:9/x"));
        assert!(https_or_loopback("http://localhost:9/x"));
        assert!(https_or_loopback("http://[::1]:9/x"));
        assert!(!https_or_loopback("http://platform.arkavo.net/x"));
        assert!(!https_or_loopback("ftp://127.0.0.1/x"));
    }
}
