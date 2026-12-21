use anyhow::{Context, Result};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use iroh_base::TransportAddr;
use iroh_blobs::BlobsProtocol;
use iroh_blobs::api::blobs::Bitfield;
use iroh_blobs::protocol::{
    ChunkRanges, ChunkRangesExt, ChunkRangesSeq, GetManyRequest, GetRequest, ObserveRequest,
    PushRequest,
};
use iroh_blobs::store::mem::MemStore;
use iroh_blobs::{Hash, HashAndFormat};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;

/// Parse an endpoint ID string into an `EndpointId`.
pub fn parse_endpoint_id(s: &str) -> Result<EndpointId> {
    EndpointId::from_str(s).context("Invalid endpoint ID")
}

/// Build an `EndpointAddr` from a node ID and optional direct address.
pub fn build_endpoint_addr(node_id: EndpointId, addr: Option<SocketAddr>) -> EndpointAddr {
    let mut addrs = BTreeSet::new();
    if let Some(addr) = addr {
        addrs.insert(TransportAddr::Ip(addr));
    }
    EndpointAddr { id: node_id, addrs }
}

/// An Iroh test client that can connect to remote nodes, push blobs, and fetch blobs.
pub struct IrohTestClient {
    endpoint: Endpoint,
    store: MemStore,
}

/// Load the Ed25519 secret key stored as 64 hex characters in `path`,
/// generating and saving a new one (mode 0600) when the file does not
/// exist. The same file gives `publish-session` and a later push the same
/// endpoint ID, which a publish session requires.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let bytes: [u8; 32] = hex::decode(text.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .with_context(|| format!("{} must hold a 32-byte key as hex", path.display()))?;
            Ok(SecretKey::from_bytes(&bytes))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options
                .open(path)
                .with_context(|| format!("Failed to create {}", path.display()))?;
            std::io::Write::write_all(&mut file, hex::encode(key.to_bytes()).as_bytes())
                .with_context(|| format!("Failed to write {}", path.display()))?;
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("Failed to read {}", path.display())),
    }
}

impl IrohTestClient {
    /// Create a new Iroh test client with a memory store and endpoint bound on a random port.
    pub async fn new() -> Result<Self> {
        Self::with_secret_key(None).await
    }

    /// Like [`Self::new`], with a fixed endpoint key (a random one when
    /// `None`). A push to a gated node must come from the endpoint a publish
    /// session names.
    pub async fn with_secret_key(secret_key: Option<SecretKey>) -> Result<Self> {
        let store = MemStore::new();
        // ML-KEM-1024 first for the QUIC handshake and the relay and DNS
        // connections (pq_tls).
        let mut builder = Endpoint::builder(presets::N0)
            .crypto_provider(std::sync::Arc::new(crate::pq_tls::provider()));
        if let Some(key) = secret_key {
            builder = builder.secret_key(key);
        }
        let endpoint = builder
            .bind_addr((Ipv4Addr::UNSPECIFIED, 0u16))
            .context("Invalid bind address")?
            .bind()
            .await
            .context("Failed to bind client endpoint")?;
        endpoint.online().await;
        // Create the blobs protocol handler (needed for store operations)
        let _blobs = BlobsProtocol::new(&store, None);
        Ok(Self { endpoint, store })
    }

    /// This client's endpoint ID, which a publish session names.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Add bytes to the local store and return the hash.
    pub async fn add_bytes(&self, data: &[u8]) -> Result<Hash> {
        let tag_info = self
            .store
            .add_slice(data)
            .await
            .context("Failed to add bytes to store")?;
        Ok(tag_info.hash)
    }

    /// Push a blob to a remote node. Adds the data to the local store first,
    /// then sends it to the remote node using the iroh-blobs push protocol.
    pub async fn push_to_node(&self, addr: impl Into<EndpointAddr>, data: &[u8]) -> Result<Hash> {
        // Add blob to local store
        let hash = self.add_bytes(data).await?;

        // Connect to remote node using the blobs ALPN
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;

        // Keep a handle to prevent the connection from closing before the
        // server has processed the push. execute_push takes ownership of its
        // Connection, but Connection is Clone — the underlying QUIC connection
        // stays open as long as any handle exists.
        let _conn_guard = conn.clone();

        // Create a push request for the entire blob
        let request = PushRequest::from(GetRequest::blob(hash));

        // Execute the push using the remote API
        let _stats = self
            .store
            .remote()
            .execute_push(conn, request)
            .await
            .context("Failed to push blob to remote node")?;

        // Give the server time to process the push before dropping the connection
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        Ok(hash)
    }

    /// Start pushing `data` and abandon the push after `run_for`, closing
    /// the connection mid-transfer: a push that ends early, for tests.
    pub async fn push_to_node_abandoned(
        &self,
        addr: impl Into<EndpointAddr>,
        data: &[u8],
        run_for: std::time::Duration,
    ) -> Result<Hash> {
        let hash = self.add_bytes(data).await?;
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;
        let request = PushRequest::from(GetRequest::blob(hash));
        let push = self.store.remote().execute_push(conn.clone(), request);
        let _ = tokio::time::timeout(run_for, push).await;
        conn.close(0u32.into(), b"abandoned");
        Ok(hash)
    }

    /// Push `children` as a hash sequence in one request: the sequence's
    /// blob and every child. Returns the sequence's hash. A node that takes
    /// only single blobs refuses it.
    pub async fn push_hash_seq_to_node(
        &self,
        addr: impl Into<EndpointAddr>,
        children: &[&[u8]],
    ) -> Result<Hash> {
        let mut hashes = Vec::with_capacity(children.len());
        for child in children {
            hashes.push(self.add_bytes(child).await?);
        }
        let seq: iroh_blobs::hashseq::HashSeq = hashes.into_iter().collect();
        let root = self.add_bytes(&seq.into_inner()).await?;
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;
        let _conn_guard = conn.clone();
        let request = PushRequest::new(root, iroh_blobs::protocol::ChunkRangesSeq::all());
        self.store
            .remote()
            .execute_push(conn, request)
            .await
            .context("Failed to push hash sequence to remote node")?;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Ok(root)
    }

    /// Get `hash` and, reading it as a hash sequence, every blob it lists,
    /// in one request.
    pub async fn get_hash_seq_from_node(
        &self,
        addr: impl Into<EndpointAddr>,
        hash: Hash,
    ) -> Result<()> {
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;
        self.store
            .remote()
            .execute_get(
                conn,
                GetRequest::new(hash, iroh_blobs::protocol::ChunkRangesSeq::all()),
            )
            .await
            .context("Failed to get hash sequence from remote node")?;
        Ok(())
    }

    /// Start pushing `data`, then stop sending without closing anything, as
    /// a peer on a dead link does: the push is polled for `run_for`, then
    /// held unpolled with its connection open until the returned guard is
    /// dropped.
    pub async fn push_to_node_stalled(
        &self,
        addr: impl Into<EndpointAddr>,
        data: &[u8],
        run_for: std::time::Duration,
    ) -> Result<(Hash, StalledPush)> {
        let hash = self.add_bytes(data).await?;
        let stalled = self.push_added_stalled(addr, hash, run_for).await?;
        Ok((hash, stalled))
    }

    /// [`push_to_node_stalled`](Self::push_to_node_stalled) for a blob already
    /// added with [`add_bytes`](Self::add_bytes), so hashing it takes no time here.
    pub async fn push_added_stalled(
        &self,
        addr: impl Into<EndpointAddr>,
        hash: Hash,
        run_for: std::time::Duration,
    ) -> Result<StalledPush> {
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;
        let request = PushRequest::from(GetRequest::blob(hash));
        let mut push: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = {
            let push = self.store.remote().execute_push(conn.clone(), request);
            Box::pin(async move {
                let _ = push.await;
            })
        };
        let _ = tokio::time::timeout(run_for, &mut push).await;
        Ok(StalledPush {
            _push: push,
            _conn: conn,
        })
    }

    /// Fetch a blob from a remote node by hash. A blob already complete in
    /// this client's store is returned without asking the node, so a client
    /// that pushed a blob cannot use this to check the node has it.
    pub async fn fetch_from_node(
        &self,
        addr: impl Into<EndpointAddr>,
        hash: Hash,
    ) -> Result<bytes::Bytes> {
        // Connect to remote node using the blobs ALPN
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;

        // Fetch the blob using the remote API (this stores it locally too)
        let content = HashAndFormat::raw(hash);
        let _stats = self
            .store
            .remote()
            .fetch(conn, content)
            .await
            .context("Failed to fetch blob from remote node")?;

        // Read the fetched data from the local store
        let data = self
            .store
            .get_bytes(hash)
            .await
            .context("Failed to read fetched blob from local store")?;

        Ok(data)
    }

    /// Open a reusable QUIC connection to `addr` on the `iroh-blobs` ALPN.
    /// Callers streaming multiple ranges or segments from the same node should
    /// reuse one connection across [`Self::get_ranges_on`] /
    /// [`Self::get_byte_range_on`] calls.
    pub async fn connect(
        &self,
        addr: impl Into<EndpointAddr>,
    ) -> Result<iroh::endpoint::Connection> {
        self.endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")
    }

    /// Learn the exact byte length of `hash` on an open connection by
    /// fetching the last chunk (`ChunkRanges::last_chunk()`), which BAO
    /// authenticates against `hash` along with the blob's exact length.
    pub async fn probe_size_on(
        &self,
        conn: &iroh::endpoint::Connection,
        hash: Hash,
    ) -> Result<u64> {
        let request = GetRequest::new(
            hash,
            ChunkRangesSeq::from_ranges([ChunkRanges::last_chunk()]),
        );
        self.store
            .remote()
            .execute_get(conn.clone(), request)
            .await
            .context("Failed to probe blob size from remote node")?;
        let bitfield = self
            .store
            .observe(hash)
            .await
            .context("Failed to read probed blob size from local store")?;
        Ok(bitfield.size())
    }

    /// Get only the 1 KiB chunks `chunks` of `hash` over an existing
    /// connection, then read `bytes` of it from this client's store. The
    /// client verifies every chunk group it receives against `hash`.
    pub async fn get_ranges_on(
        &self,
        conn: &iroh::endpoint::Connection,
        hash: Hash,
        chunks: ChunkRanges,
        bytes: std::ops::Range<u64>,
    ) -> Result<Vec<u8>> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let request = GetRequest::new(hash, ChunkRangesSeq::from_ranges([chunks]));
        self.store
            .remote()
            .execute_get(conn.clone(), request)
            .await
            .context("Failed to get ranges from remote node")?;
        let expected_len = bytes.end - bytes.start;
        let data = self
            .store
            .export_ranges(hash, bytes.clone())
            .concatenate()
            .await
            .context("Failed to read fetched ranges from local store")?;
        if data.len() as u64 != expected_len {
            anyhow::bail!(
                "requested byte range {}..{} ({expected_len} bytes) exceeds blob bounds (got {} bytes)",
                bytes.start,
                bytes.end,
                data.len()
            );
        }
        Ok(data)
    }

    /// Fetch the exact byte range `bytes` of `hash` over an existing
    /// connection, requesting only the minimal 1 KiB chunks not already
    /// verified in this client's local store.
    pub async fn get_byte_range_on(
        &self,
        conn: &iroh::endpoint::Connection,
        hash: Hash,
        bytes: std::ops::Range<u64>,
    ) -> Result<Vec<u8>> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let wanted = crate::test_cli::tdf_stream::byte_range_to_chunk_ranges(&bytes);
        let missing = match self.store.observe(hash).await {
            Ok(bitfield) => &wanted - &bitfield.ranges,
            Err(_) => wanted,
        };
        if !missing.is_empty() {
            let request = GetRequest::new(hash, ChunkRangesSeq::from_ranges([missing]));
            self.store
                .remote()
                .execute_get(conn.clone(), request)
                .await
                .context("Failed to get ranges from remote node")?;
        }
        let expected_len = bytes.end - bytes.start;
        let data = self
            .store
            .export_ranges(hash, bytes.clone())
            .concatenate()
            .await
            .context("Failed to read fetched ranges from local store")?;
        if data.len() as u64 != expected_len {
            anyhow::bail!(
                "requested byte range {}..{} ({expected_len} bytes) exceeds blob bounds (got {} bytes)",
                bytes.start,
                bytes.end,
                data.len()
            );
        }
        Ok(data)
    }

    /// Get only the 1 KiB chunks `chunks` of `hash` from a remote node, then
    /// read `bytes` of it from this client's store. The client verifies every
    /// chunk group it receives against the hash.
    pub async fn get_ranges_from_node(
        &self,
        addr: impl Into<EndpointAddr>,
        hash: Hash,
        chunks: ChunkRanges,
        bytes: std::ops::Range<u64>,
    ) -> Result<Vec<u8>> {
        let conn = self.connect(addr).await?;
        self.get_ranges_on(&conn, hash, chunks, bytes).await
    }

    /// Fetch blobs from a remote node with one get-many request, returning
    /// them in the order of `hashes`. Unlike [`Self::fetch_from_node`], this
    /// asks the node even for blobs this client already holds.
    pub async fn get_many_from_node(
        &self,
        addr: impl Into<EndpointAddr>,
        hashes: &[Hash],
    ) -> Result<Vec<bytes::Bytes>> {
        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;
        self.store
            .remote()
            .execute_get_many(conn, GetManyRequest::from_iter(hashes.iter().copied()))
            .complete()
            .await
            .context("Failed to get blobs from remote node")?;
        let mut blobs = Vec::with_capacity(hashes.len());
        for hash in hashes {
            blobs.push(
                self.store
                    .get_bytes(*hash)
                    .await
                    .context("Failed to read fetched blob from local store")?,
            );
        }
        Ok(blobs)
    }

    /// The remote node's first answer to an observe request: which ranges of
    /// the blob it holds. Observing a hash the node does not hold can create an
    /// empty entry for it there.
    pub async fn observe_on_node(
        &self,
        addr: impl Into<EndpointAddr>,
        hash: Hash,
    ) -> Result<Bitfield> {
        use futures::StreamExt;

        let conn = self
            .endpoint
            .connect(addr, iroh_blobs::ALPN)
            .await
            .context("Failed to connect to remote node")?;
        let updates = self.store.remote().observe(conn, ObserveRequest::new(hash));
        let mut updates = std::pin::pin!(updates);
        updates
            .next()
            .await
            .context("Observe stream ended without an answer")?
            .context("Failed to observe blob on remote node")
    }

    /// Shut down the client endpoint.
    pub async fn shutdown(self) -> Result<()> {
        self.endpoint.close().await;
        Ok(())
    }
}

/// A push that stopped sending; dropping it lets the push and its
/// connection go.
pub struct StalledPush {
    _push: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    _conn: iroh::endpoint::Connection,
}
