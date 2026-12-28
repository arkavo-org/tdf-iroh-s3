use anyhow::{Context, Result};
use clap::Parser;
use std::io::IsTerminal;
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::EnvFilter;

use std::sync::Arc;

use tdf_iroh_s3::auth::CwtVerifier;
use tdf_iroh_s3::authz::{
    AuthZenClient, AuthzProtocol, ConnectAuthzClient, SharedDecisionProvider,
};
use tdf_iroh_s3::catalogs_api;
use tdf_iroh_s3::catalogs_v2_api;
use tdf_iroh_s3::config::{AuthzConfig, Config, PublishDecisions};
use tdf_iroh_s3::deletion::accounts::{AccountTable, Accounts};
use tdf_iroh_s3::deletion::lease::{Clock, LOCK, Leased, Taken};
use tdf_iroh_s3::deletion::operator::{self, Outcome, Requested};
use tdf_iroh_s3::deletion::sweep::{Aborted, sweep};
use tdf_iroh_s3::moderation::{self, Moderation, ModerationApi, PublishGate, PublishPolicy};
use tdf_iroh_s3::node::TdfIrohNode;
use tdf_iroh_s3::node_api;
use tdf_iroh_s3::ownership::{self, OwnerStore, Released};
use tdf_iroh_s3::publish_decision::PublishDecider;
use tdf_iroh_s3::ssm;
use tdf_iroh_s3::store::s3::S3Client;
use tdf_iroh_s3::tags_api::{self, ApiState, TagPublishing};
use tdf_iroh_s3::tls;

#[derive(Parser)]
#[command(
    name = "tdf-iroh-s3",
    about = "TDF-validated Iroh peer with S3 blob storage"
)]
struct Cli {
    #[arg(short, long, default_value = "/etc/tdf-iroh-s3/config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Create owner records for the recordings live catalogs list (a dry run
    /// unless --write)
    ///
    /// For each recording a live catalog lists: no owner record and one
    /// listing account → claim it for that account; listed by more than one
    /// account, or owned by an account that doesn't list it → a conflict,
    /// nothing written. Run before ownership is enforced, until the dry run
    /// reports no conflicts. Exits 1 on any conflict.
    ClaimOwners {
        /// Create the records; without it, only report.
        #[arg(long)]
        write: bool,
    },
    /// Delete a recording's owner record if it names --subject
    ///
    /// Deletes every version, so the next push claims the recording. For an
    /// account deleted without emptying its catalog. Exits 1 if nothing is
    /// released, or if another deletion run holds the lease
    /// (deletion-requests/lock).
    ReleaseOwner {
        /// The recording's BLAKE3 hash, 64 lowercase hex characters.
        #[arg(long)]
        hash: String,
        /// The subject the record must name (compared canonically).
        #[arg(long)]
        subject: String,
        /// Why; printed, not stored.
        #[arg(long)]
        reason: String,
    },
    /// Delete what owners and operators asked to delete, every version,
    /// once it is due (a dry run unless --delete)
    ///
    /// Folds committed catalog transitions into deletion requests, then
    /// deletes each recording, catalog envelope and subject that is due (a
    /// subject's pointers, then its transitions), re-checking each just
    /// before. With [deletion] accounts_table, everything of an account
    /// identity deleted is due at once, but what is blocked. One line per
    /// item, then counts. Anything unreadable, or a failed lookup, aborts
    /// the run before it writes anything. Exits 1 if the run aborts or any
    /// item fails. --delete first takes the deletion lease
    /// (deletion-requests/lock), and exits 1 if another run holds it.
    SweepDeletions {
        /// Write and delete; without it, only report.
        #[arg(long)]
        delete: bool,
    },
    /// Ask the sweep to delete blocked recordings (--hash) or everything
    /// an account published (--all)
    ///
    /// --hash: each hash must be a recording's (not a catalog envelope's)
    /// with an active block; a scope-hash request for each. --all: the
    /// subject must have an active catalog block and an active suspension;
    /// a scope-subject request for every hash in the live index of each of
    /// its pointers and every hash its owner records name, then a request
    /// for the subject (its pointers and transitions). Nothing is written
    /// unless every precondition holds. One line per key; sweep-deletions
    /// --delete then deletes them. Exits 1 if refused, or if another
    /// deletion run holds the lease (deletion-requests/lock).
    RequestDeletion {
        /// The account, compared canonically: keys carry `<uuid>` for
        /// `arkavo:<uuid>`.
        #[arg(long)]
        subject: String,
        /// Blocked recordings' BLAKE3 hashes, 64 lowercase hex characters.
        #[arg(long, num_args = 1.., conflicts_with = "all", required_unless_present = "all")]
        hash: Vec<String>,
        /// Everything the subject published; needs its catalog block and
        /// its suspension.
        #[arg(long)]
        all: bool,
        /// Why; stored in each request.
        #[arg(long)]
        reason: String,
    },
    /// Ask the decision service one question as the node would, for a
    /// synthetic person with no entitlements
    ///
    /// Builds the node's decision client from `[catalog.authz]` (its
    /// protocol and service credential, the secret from SSM as at start)
    /// and asks `--action` on one resource carrying `--fqn`, with the node's
    /// environment. Prints `permit`, or `deny` and the reason; a deny is
    /// the expected answer and shows the round trip works. Exits 1 if the
    /// service doesn't answer. Prints no token or claim.
    ///
    /// Over `opentdf-v2` the person is the token in the environment variable
    /// PROBE_PERSON_TOKEN, or without it a placeholder that no issuer signed,
    /// which is always denied. Over `authzen` it is `tdf-iroh-s3-probe` under
    /// `[http] expected_issuer`, and with --account-id it also carries that
    /// `arkavo_account_id`, for a grant to every signed-in person: use an id
    /// no account has.
    ProbeDecision {
        /// The action asked: `read` (catalog reads) or `publish`.
        #[arg(long, default_value = "read")]
        action: String,
        /// The attribute value FQN the resource carries.
        #[arg(long)]
        fqn: String,
        /// An `arkavo_account_id` for the synthetic person (`authzen` only):
        /// a lowercase UUID that identity never assigns.
        #[arg(long, value_parser = lower_uuid)]
        account_id: Option<String>,
    },
}

/// A lowercase hyphenated UUID, for `--account-id`.
fn lower_uuid(s: &str) -> Result<String, String> {
    let groups: Vec<&str> = s.split('-').collect();
    let shaped = groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    if shaped {
        Ok(s.to_string())
    } else {
        Err("not a lowercase UUID".into())
    }
}

/// `claim-owners`: one line per claim and per conflict, then counts.
async fn claim_owners(config: &Config, write: bool) -> Result<()> {
    let s3 = S3Client::from_config(&config.s3).await?;
    let report = ownership::claim_owners(&s3, write, moderation::now_secs()).await?;
    let verb = if write { "claimed" } else { "would claim" };
    for (hash, subject) in &report.claimed {
        println!("{verb} {hash} {subject}");
    }
    for conflict in &report.conflicts {
        let owner = match &conflict.owner {
            Some(owner) => format!("owner {owner}"),
            None => "no owner record".to_string(),
        };
        println!(
            "conflict {}: listed by {}; {owner}",
            conflict.hash,
            conflict.listers.join(", ")
        );
    }
    println!(
        "{} owned, {} {verb}, {} conflicts",
        report.owned,
        report.claimed.len(),
        report.conflicts.len()
    );
    anyhow::ensure!(
        report.conflicts.is_empty(),
        "{} conflicts: ownership can't be enforced until there are none",
        report.conflicts.len()
    );
    Ok(())
}

/// Take the deletion lease for `command` (`deletion::lease`), or refuse:
/// another deletion run holds it.
async fn take_lease(config: &Config, command: &str) -> Result<Leased<S3Client>> {
    let s3 = S3Client::from_config(&config.s3).await?;
    let holder = format!("{} pid {}", host_name(), std::process::id());
    let clock: Clock = Arc::new(moderation::now_secs);
    match Leased::acquire(s3, &holder, command, clock).await? {
        Taken::Leased(leased) => Ok(leased),
        Taken::Busy(held) => {
            anyhow::bail!("another deletion run holds {LOCK}: {held}; try again once it's done")
        }
    }
}

/// Give the lease back. A release that fails is only logged: the lease
/// expires on its own.
async fn release(leased: Leased<S3Client>) {
    if let Err(e) = leased.release().await {
        tracing::warn!(
            error = format!("{e:#}"),
            "Deletion lease not released; it expires on its own"
        );
    }
}

/// This machine's name, for the lease's holder: `HOSTNAME`, else what
/// `hostname` prints.
fn host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|out| String::from_utf8(out.stdout).ok())
        })
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "an unnamed host".to_string())
}

/// `release-owner`: what it did, or why it didn't.
async fn release_owner(config: &Config, hash: &str, subject: &str, reason: &str) -> Result<()> {
    anyhow::ensure!(!reason.trim().is_empty(), "--reason must not be empty");
    let leased = take_lease(config, "release-owner").await?;
    let released = ownership::release_owner(&leased, hash, subject).await;
    release(leased).await;
    match released? {
        Released::Deleted(versions) => {
            println!("released {hash} from {subject} ({versions} versions): {reason}");
            Ok(())
        }
        Released::NotOwner(owner) => {
            println!("not released: {hash} is owned by {owner}, not {subject}");
            anyhow::bail!("not released")
        }
        Released::NoRecord => {
            println!("not released: {hash} has no owner record");
            anyhow::bail!("not released")
        }
    }
}

/// `sweep-deletions`: the report, first saying if the account check is off,
/// then counts. Exits 1 when any item
/// failed or an account once read as deleted reads otherwise, or when the
/// run aborts: then the lines of what it did until
/// then, without counts, and the error chain on stderr.
async fn sweep_deletions(config: &Config, delete: bool) -> Result<()> {
    let accounts = match &config.deletion {
        None => {
            println!("accounts not looked up: no [deletion] accounts_table");
            None
        }
        Some(d) => Some(AccountTable::connect(&config.s3.region, &d.accounts_table).await),
    };
    let accounts = accounts.as_ref().map(|a| a as &dyn Accounts);
    // A dry run writes nothing, and takes no lease.
    let swept = if delete {
        let leased = take_lease(config, "sweep-deletions --delete").await?;
        let swept = sweep(&leased, accounts, true, moderation::now_secs()).await;
        release(leased).await;
        swept
    } else {
        let s3 = S3Client::from_config(&config.s3).await?;
        sweep(&s3, accounts, false, moderation::now_secs()).await
    };
    let report = match swept {
        Ok(report) => report,
        Err(Aborted { report, error }) => {
            for line in &report.lines {
                println!("{line}");
            }
            eprintln!("sweep-deletions aborted: {error:#}");
            std::process::exit(1);
        }
    };
    println!("{report}");
    if report.failures > 0 || report.doubtful > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// `request-deletion`: one line per key, then, for `--all`, its coverage.
/// Exits 1 when refused (the error on stderr), with nothing written.
async fn request_deletion(
    config: &Config,
    subject: &str,
    hashes: &[String],
    all: bool,
    reason: &str,
) -> Result<()> {
    let leased = take_lease(config, "request-deletion").await?;
    let now = moderation::now_secs();
    let requested = if all {
        operator::request_all(&leased, subject, reason, now).await
    } else {
        operator::request_hashes(&leased, subject, hashes, reason, now).await
    };
    release(leased).await;
    let requested = requested?;
    let reason = reason.trim();
    let other_scope = if all { "hash" } else { "subject" };
    for Requested { key, outcome } in &requested {
        match outcome {
            Outcome::Requested => println!("requested {key}: {reason}"),
            Outcome::Renewed => println!("requested {key} (replaces a deleted request): {reason}"),
            Outcome::Rescoped => println!(
                "requested {key} (replaces a pending scope-{other_scope} request): {reason}"
            ),
            Outcome::TakenOver => {
                println!("requested {key} (replaces the account check's request): {reason}")
            }
            Outcome::Withdrawn => println!("withdrawn {key}: the account check's request"),
            Outcome::Exists => println!("exists {key}"),
        }
    }
    if all {
        println!("coverage: live indexes and owner records; add --hash for anything else");
    }
    Ok(())
}

/// The log filter when `RUST_LOG` isn't set. The service's: the store's
/// garbage collector logs at info each time it skips a run, which it does
/// every interval while no refused blob is waiting for deletion; and iroh's
/// warnings can name a peer's IP address, which the node doesn't keep (its
/// errors name only iroh's own mapped addresses). An
/// operator command's: `aws_config` logs the credentials it loads at info,
/// access key ID included.
fn default_filter(operator: bool) -> &'static str {
    if operator {
        "info,aws_config=warn"
    } else {
        "info,iroh=error,iroh_blobs=info,iroh_blobs::store::gc=warn,noq=error"
    }
}

/// Logs go to stdout for the service, which the CloudWatch agent ships
/// from the journal, and to stderr for an operator command, whose stdout
/// is only its report, to pipe or save.
fn init_tracing(operator: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_filter(operator)));
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
    if operator {
        logs.with_writer(std::io::stderr)
            .with_ansi(std::io::stderr().is_terminal())
            .init();
    } else {
        logs.init();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.command.is_some());

    // reqwest pulls in ring and axum-server pulls in aws-lc-rs; with both
    // compiled in, rustls needs the process default chosen explicitly. This
    // one is for outbound clients (reqwest, the AWS SDK): post-quantum, with
    // the X25519MLKEM768 hybrid first so third-party servers don't answer
    // with a HelloRetryRequest (pq_tls). The listener and the iroh endpoint
    // keep ML-KEM-1024 first.
    let _ = tdf_iroh_s3::pq_tls::client_default_provider().install_default();

    let config = Config::from_file(&cli.config)?;
    info!("Config loaded from {:?}", cli.config);
    info!("S3: {}:{}", config.s3.bucket, config.s3.region);
    if let Some(Command::SweepDeletions { .. }) = cli.command {
        tdf_iroh_s3::config::refuse_unknown_sections(&cli.config)?;
    }
    match cli.command {
        Some(Command::ClaimOwners { write }) => return claim_owners(&config, write).await,
        Some(Command::ReleaseOwner {
            hash,
            subject,
            reason,
        }) => return release_owner(&config, &hash, &subject, &reason).await,
        Some(Command::SweepDeletions { delete }) => return sweep_deletions(&config, delete).await,
        Some(Command::RequestDeletion {
            subject,
            hash,
            all,
            reason,
        }) => return request_deletion(&config, &subject, &hash, all, &reason).await,
        Some(Command::ProbeDecision {
            action,
            fqn,
            account_id,
        }) => {
            return probe_decision(&config, &action, &fqn, account_id.as_deref()).await;
        }
        None => {}
    }
    info!(
        "Required attributes: {:?}",
        config.validation.required_attributes
    );
    info!("Assertion check: {}", config.validation.assertion.enabled);

    // One decision service client, shared by the catalog v2 reads (HTTP)
    // and the publishing decisions (tdf-iroh-s3#35). Built only when one of them uses it, since building
    // it may read a secret from SSM.
    let provider = if config.http.enabled || config.publishing.decisions != PublishDecisions::Local
    {
        decision_provider(&config).await?
    } else {
        None
    };
    // Catalog publish decisions (opentdf-platform#78) ask the same service
    // as catalog reads: without it every catalog publish would fail closed.
    if config.publishing.catalog_decisions != PublishDecisions::Local {
        anyhow::ensure!(
            provider.is_some(),
            "[publishing] catalog_decisions = {:?} needs [catalog.authz]",
            config.publishing.catalog_decisions
        );
        anyhow::ensure!(
            !config.publishing.catalog_action.trim().is_empty(),
            "[publishing] catalog_action must not be empty"
        );
    }
    // A chain read back from a publish session carries no token, so the
    // OpenTDF client's token mode could never decide a push: every push
    // would be refused.
    if config.publishing.decisions != PublishDecisions::Local
        && config
            .catalog
            .authz
            .protocol
            .eq_ignore_ascii_case("opentdf-v2")
    {
        let entity_mode: tdf_iroh_s3::authz::EntityMode = config
            .catalog
            .authz
            .entity_mode
            .parse()
            .map_err(|e: String| anyhow::anyhow!(e))?;
        anyhow::ensure!(
            entity_mode == tdf_iroh_s3::authz::EntityMode::Claims,
            "[publishing] decisions = {:?} needs [catalog.authz] protocol authzen or entity_mode claims",
            config.publishing.decisions
        );
    }
    let environment = environment_entity(&config.catalog.authz);
    let decider = Arc::new(PublishDecider::new(
        config.publishing.decisions,
        provider.clone(),
        config.publishing.entitlement.clone(),
        environment.clone(),
    )?);
    info!(
        "Publish decisions: {:?}; catalog publish decisions: {:?}",
        config.publishing.decisions, config.publishing.catalog_decisions
    );
    if decider.asks() && !config.publishing.required {
        tracing::warn!(
            "[publishing] decisions = {:?} has no effect while required = false",
            config.publishing.decisions
        );
    }

    // Creator publishing gate (tdf-iroh-s3#17). Moderation records are read
    // before the node accepts anything, and startup fails if they cannot be:
    // a node that forgot its suspensions must not come up.
    let gate = if config.publishing.required {
        let store = Arc::new(S3Client::from_config(&config.s3).await?);
        let view = Arc::new(Moderation::default());
        view.reload(store.as_ref())
            .await
            .context("Failed to load moderation records")?;
        view.spawn_refresh(
            Arc::clone(&store),
            std::time::Duration::from_secs(config.publishing.moderation_refresh_secs.max(5)),
        );
        info!(
            "Publishing gate on: entitlement {}, {} suspension(s), {} block(s)",
            config.publishing.entitlement,
            view.active_suspensions().len(),
            view.active_blocks().len()
        );
        if !config.http.enabled {
            tracing::warn!(
                "[publishing] required but [http] disabled: no publish session can be opened, so every push is refused"
            );
        }
        Some(Arc::new(
            PublishGate::new(view)
                .with_owner_store(Arc::clone(&store) as Arc<dyn OwnerStore>)
                .with_session_store(store)
                .with_decider(Arc::clone(&decider))
                .with_session_ttl(std::time::Duration::from_secs(
                    config.publishing.session_ttl_secs,
                )),
        ))
    } else {
        tracing::warn!("[publishing] required = false: pushes and tag writes are open");
        None
    };

    let node = TdfIrohNode::spawn_with_gate(config, gate.clone()).await?;
    let addr = node.addr();
    info!("Node running at {}", addr.id);
    info!(
        "Public addresses for GET /node: {:?}",
        node.config.iroh.public_addresses
    );

    // HTTP API: catalog publishing and resolution, CWT-authenticated
    // against the configured IdP key set.
    let mut https = None;
    if node.config.http.enabled {
        let http_cfg = &node.config.http;
        anyhow::ensure!(
            !http_cfg.cose_keys_url.is_empty(),
            "[http] enabled requires cose_keys_url (e.g. https://identity.arkavo.net/.well-known/cose-keys)"
        );
        let expected_iss = if http_cfg.expected_issuer.is_empty() {
            tracing::warn!(
                "[http] expected_issuer unset — any token signed by the key set is accepted"
            );
            None
        } else {
            Some(http_cfg.expected_issuer.clone())
        };
        let verifier = Arc::new(CwtVerifier::new(
            http_cfg.cose_keys_url.clone(),
            expected_iss,
        ));
        let pub_cfg = &node.config.publishing;
        let policy = Arc::new(PublishPolicy {
            entitlement: Some(pub_cfg.entitlement.clone()).filter(|e| !e.is_empty()),
            audience: Some(pub_cfg.audience.clone()).filter(|a| !a.is_empty()),
            session_ttl: std::time::Duration::from_secs(pub_cfg.session_ttl_secs),
            operator_client_ids: pub_cfg.operator_client_ids.iter().cloned().collect(),
            decider: Arc::clone(&decider),
        });
        let state = Arc::new(ApiState {
            store: Arc::clone(&node.s3_client),
            verifier: Arc::clone(&verifier),
            publishing: gate.as_ref().map(|g| TagPublishing {
                policy: Arc::clone(&policy),
                moderation: Arc::clone(&g.moderation),
            }),
        });
        // The creator catalog routes exist whenever HTTP does; on an
        // ungated node they still verify tokens but skip the publishing
        // checks. Resolving a catalog asks the catalog decision service
        // (`[catalog.authz]`) whether the reader may open it.
        let v2 = catalogs_v2_api::state(
            Arc::clone(&state),
            &http_cfg.passkey_rp_id,
            &http_cfg.passkey_status_url,
            catalogs_v2_api::Readers {
                provider: provider.clone(),
                action: node.config.catalog.authz.action.clone(),
                environment: environment.clone(),
                audience: Some(node.config.catalog.authz.reader_audience.clone())
                    .filter(|a| !a.is_empty()),
            },
            catalogs_v2_api::Publishers {
                mode: pub_cfg.catalog_decisions,
                action: pub_cfg.catalog_action.clone(),
            },
        );
        info!(
            "Catalog publish decisions: {:?} (action {:?})",
            pub_cfg.catalog_decisions, pub_cfg.catalog_action
        );
        if provider.is_none() {
            tracing::warn!(
                "[catalog.authz] endpoint unset — GET /v2/catalogs answers 502 decision unavailable"
            );
        }
        let mut router = tags_api::router(Arc::clone(&state))
            .merge(catalogs_api::router(state))
            .merge(catalogs_v2_api::router(v2))
            .merge(node_api::router(node_api::live(
                node.endpoint().clone(),
                &node.config.iroh.public_addresses,
                node.config.validation.max_blob_bytes,
            )));
        if let Some(g) = &gate {
            if policy.operator_client_ids.is_empty() {
                tracing::warn!(
                    "[publishing] operator_client_ids empty: the moderation API answers 503"
                );
            }
            router = router.merge(moderation::router(Arc::new(ModerationApi {
                store: Arc::clone(&node.s3_client),
                verifier: Arc::clone(&verifier),
                gate: Arc::clone(g),
                policy: Arc::clone(&policy),
            })));
        }

        if let Some(tls_cfg) = &http_cfg.tls {
            anyhow::ensure!(
                tls_cfg.bind_port != http_cfg.bind_port,
                "[http.tls] bind_port {} must differ from [http] bind_port",
                tls_cfg.bind_port
            );
        }
        // With TLS on, the plain listener stays for on-host checks only.
        let plain_host = if http_cfg.tls.is_some() {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            http_cfg.bind_address
        };
        let listener = tokio::net::TcpListener::bind((plain_host, http_cfg.bind_port)).await?;
        info!("HTTP API listening on {}", listener.local_addr()?);
        if let Some(tls_cfg) = &http_cfg.tls {
            let tls_router = router.clone();
            let tls_cfg = tls_cfg.clone();
            https = Some(tokio::spawn(async move {
                tls::serve_https(&tls_cfg, tls_router).await
            }));
        }
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                tracing::error!("HTTP tag API exited: {e}");
            }
        });
    }

    // With TLS on, HTTPS is the only externally reachable API: if it ends,
    // exit non-zero so systemd restarts the node instead of leaving it dark.
    // The same goes for the store's garbage collector, the only cleanup of
    // staged pushes: a restart starts a fresh one.
    let https = async {
        match https {
            Some(https) => match https.await {
                Ok(Ok(())) => anyhow::anyhow!("HTTPS listener stopped"),
                Ok(Err(e)) => e,
                Err(e) => anyhow::Error::from(e).context("HTTPS task"),
            },
            None => std::future::pending().await,
        }
    };
    let signal = tokio::select! {
        signal = shutdown_signal() => signal?,
        err = https => {
            node.shutdown().await?;
            return Err(err);
        }
        () = node.collector_stopped() => {
            node.shutdown().await?;
            anyhow::bail!("The store's garbage collector stopped; restarting for a fresh one");
        }
    };
    info!("{signal} received, shutting down...");
    node.shutdown().await?;
    info!("Done.");

    Ok(())
}

/// Wait for Ctrl-C (SIGINT) or, on Unix, SIGTERM, which is what systemd
/// sends on `systemctl stop`. Returns the signal's name.
async fn shutdown_signal() -> Result<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).context("Installing SIGTERM handler")?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => {
                r.context("Waiting for Ctrl-C")?;
                Ok("SIGINT")
            }
            _ = term.recv() => Ok("SIGTERM"),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("Waiting for Ctrl-C")?;
        Ok("Ctrl-C")
    }
}

/// The environment entity this node asserts (its region), if configured.
fn environment_entity(authz: &AuthzConfig) -> Option<serde_json::Value> {
    if authz.environment_region.is_empty() {
        return None;
    }
    Some(serde_json::json!({
        "kind": "environment",
        "region": authz.environment_region,
    }))
}

/// `probe-decision`: one decision for a synthetic person, as the node asks.
async fn probe_decision(
    config: &Config,
    action: &str,
    fqn: &str,
    account_id: Option<&str>,
) -> Result<()> {
    use tdf_iroh_s3::authz::{
        ChainEntity, DecisionProvider, DecisionRequest, EntityKind, ResourceType,
    };
    let by_token =
        config.catalog.authz.protocol.parse::<AuthzProtocol>() == Ok(AuthzProtocol::OpentdfV2);
    anyhow::ensure!(
        !(by_token && account_id.is_some()),
        "--account-id works only over authzen: over opentdf-v2 the platform reads the person from \
         their token (PROBE_PERSON_TOKEN)"
    );
    let token = by_token.then(|| {
        std::env::var("PROBE_PERSON_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "tdf-iroh-s3-probe".to_string())
    });
    let provider = decision_provider(config)
        .await?
        .context("[catalog.authz] endpoint unset: no decision service to ask")?;
    let mut person = serde_json::json!({
        "sub": "tdf-iroh-s3-probe",
        "iss": config.http.expected_issuer,
    });
    if let Some(id) = account_id {
        person["arkavo_account_id"] = id.into();
    }
    let mut chain = vec![ChainEntity {
        kind: EntityKind::Subject,
        token,
        claims: person,
    }];
    if let Some(env) = environment_entity(&config.catalog.authz) {
        chain.push(ChainEntity {
            kind: EntityKind::Environment,
            token: None,
            claims: env,
        });
    }
    let req = DecisionRequest {
        chain,
        action: action.to_string(),
        resource_type: ResourceType::CatalogItem,
        resources: vec![("probe".to_string(), vec![fqn.to_string()])],
    };
    let decisions = provider
        .decide(req)
        .await
        .context("the decision service didn't answer")?;
    match decisions.get("probe") {
        Some(d) if d.permit => println!("permit"),
        Some(d) => println!(
            "deny{}",
            d.reason
                .map(|r| format!(" reason={}", r.as_str()))
                .unwrap_or_default()
        ),
        None => anyhow::bail!("the decision service answered nothing for the resource"),
    }
    Ok(())
}

/// The decision service client from `[catalog.authz]`, or `None` when no
/// endpoint is configured.
async fn decision_provider(config: &Config) -> Result<Option<SharedDecisionProvider>> {
    let authz = &config.catalog.authz;
    if authz.endpoint.is_empty() {
        return Ok(None);
    }
    let credential = if !authz.token_url.is_empty() {
        // Secret resolution, in order of precedence. A long-lived
        // credential should never sit in the TOML, so config is the
        // least-preferred source (tests / local override):
        //   1. config client_secret
        //   2. CATALOG_AUTHZ_CLIENT_SECRET env var
        //   3. client_secret_param in SSM (the production path —
        //      mirrors the node-secret-key load in secret_key.rs;
        //      fetched decrypted via the instance role)
        let client_secret = if !authz.client_secret.is_empty() {
            authz.client_secret.clone()
        } else {
            let from_env = std::env::var("CATALOG_AUTHZ_CLIENT_SECRET").unwrap_or_default();
            if !from_env.is_empty() {
                from_env
            } else if !authz.client_secret_param.is_empty() {
                ssm::load_secret(&authz.client_secret_param, &config.s3.region)
                    .await
                    .with_context(|| {
                        format!(
                            "[catalog.authz] loading client secret from SSM parameter {}",
                            authz.client_secret_param
                        )
                    })?
            } else {
                String::new()
            }
        };
        anyhow::ensure!(
            !authz.client_id.is_empty() && !client_secret.is_empty(),
            "[catalog.authz] token_url requires client_id and a client secret \
             (config client_secret, CATALOG_AUTHZ_CLIENT_SECRET env, or client_secret_param in SSM)"
        );
        tdf_iroh_s3::authz::ServiceCredential::ClientCredentials {
            token_url: authz.token_url.clone(),
            client_id: authz.client_id.clone(),
            client_secret,
        }
    } else if !authz.bearer_token.is_empty() {
        tdf_iroh_s3::authz::ServiceCredential::Static(authz.bearer_token.clone())
    } else {
        tracing::warn!(
            "[catalog.authz] no credential configured — the platform requires an authenticated caller, decisions will be rejected"
        );
        tdf_iroh_s3::authz::ServiceCredential::None
    };
    let protocol: AuthzProtocol = authz
        .protocol
        .parse()
        .map_err(|e: String| anyhow::anyhow!("[catalog.authz] {e}"))?;
    let provider: SharedDecisionProvider = match protocol {
        AuthzProtocol::Authzen => {
            info!("Decision service protocol authzen (PDP {})", authz.endpoint);
            Arc::new(AuthZenClient::new(authz.endpoint.clone(), credential))
        }
        AuthzProtocol::OpentdfV2 => {
            let entity_mode: tdf_iroh_s3::authz::EntityMode = authz
                .entity_mode
                .parse()
                .map_err(|e: String| anyhow::anyhow!(e))?;
            // The platform's entity resolution rejects a CWT presented as
            // a token: every decision would fail, on live traffic only.
            anyhow::ensure!(
                entity_mode == tdf_iroh_s3::authz::EntityMode::Claims,
                "[catalog.authz] protocol = \"opentdf-v2\" needs entity_mode = \"claims\""
            );
            info!(
                "Decision service protocol opentdf-v2 (PDP {})",
                authz.endpoint
            );
            Arc::new(ConnectAuthzClient::new(
                authz.endpoint.clone(),
                credential,
                entity_mode,
            ))
        }
    };
    Ok(Some(provider))
}

#[cfg(test)]
mod tests {
    use super::{decision_provider, default_filter, lower_uuid};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::EnvFilter;

    /// Collects what the filter lets through.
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

    #[test]
    fn the_service_log_leaves_out_iroh_lines_that_name_a_peer_address() {
        let lines = Lines::default();
        let writer = lines.clone();
        let logs = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new(default_filter(false)))
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(logs, || {
            // As iroh 1.6 writes them (remote_state.rs, socket.rs).
            tracing::warn!(target: "iroh::socket::remote_map::remote_state",
                addr = "203.0.113.9:4433", "failed to ping path");
            tracing::warn!(target: "iroh::socket", src = "203.0.113.9:4433", "received datagram");
            tracing::warn!(target: "noq_proto::connection", remote = "203.0.113.9:4433", "path");
            tracing::error!(target: "iroh::endpoint", "iroh error");
            tracing::info!(target: "iroh_blobs::store", "blobs info");
            tracing::info!(target: "tdf_iroh_s3::node", "node info");
            tracing::warn!(target: "aws_smithy_runtime", "aws warning");
        });
        let log = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        assert!(!log.contains("203.0.113.9"), "{log}");
        for kept in ["iroh error", "blobs info", "node info", "aws warning"] {
            assert!(log.contains(kept), "{kept} missing from {log}");
        }
    }

    fn authz_config(protocol: &str, entity_mode: &str) -> tdf_iroh_s3::config::Config {
        toml::from_str(&format!(
            r#"
[s3]
bucket = "b"
region = "us-east-1"

[catalog.authz]
endpoint = "http://127.0.0.1:1"
protocol = "{protocol}"
entity_mode = "{entity_mode}"
"#
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn the_direct_protocol_starts_only_with_claims() {
        let e = decision_provider(&authz_config("opentdf-v2", "token"))
            .await
            .err()
            .expect("token mode refused");
        assert!(format!("{e:#}").contains("needs entity_mode"), "{e:#}");
        for (protocol, mode) in [
            ("opentdf-v2", "claims"),
            ("opentdf-v2", ""),
            ("authzen", "token"),
        ] {
            assert!(
                decision_provider(&authz_config(protocol, mode))
                    .await
                    .unwrap()
                    .is_some(),
                "{protocol} {mode}"
            );
        }
    }

    #[test]
    fn the_probe_account_id_is_a_lowercase_uuid() {
        let id = "b8cbfee1-c842-44b6-953a-d6af4f843b6c";
        assert_eq!(lower_uuid(id).as_deref(), Ok(id));
        for bad in [
            "",
            "B8CBFEE1-C842-44B6-953A-D6AF4F843B6C",
            "arkavo:b8cbfee1-c842-44b6-953a-d6af4f843b6c",
            "b8cbfee1c84244b6953ad6af4f843b6c",
            "b8cbfee1-c842-44b6-953a-d6af4f843b6",
            "b8cbfee1-c842-44b6-953a-d6af4f843b6g",
            "b8cbfee1-c842-44b6-953a-d6af4f843b6c-",
        ] {
            assert!(lower_uuid(bad).is_err(), "{bad}");
        }
    }
}
