# tdf-iroh-s3

[![CI](https://github.com/arkavo-org/tdf-iroh-s3/actions/workflows/ci.yml/badge.svg)](https://github.com/arkavo-org/tdf-iroh-s3/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A persistent Iroh peer node that validates incoming blobs as OpenTDF files
and stores them in Amazon S3. Serves stored blobs back to any requesting
peer, straight from S3.

**Status:** Arkavo runs this node in production (`iroh.arkavo.net`). It is
pre-1.0 and is not published to crates.io. The HTTP API and configuration can
change between commits; the creator catalog contract is
[docs/creator-catalogs.md](docs/creator-catalogs.md).

## How It Works

1. Peers send blobs over Iroh's P2P QUIC protocol
2. Each blob is validated as a valid TDF (Trusted Data Format):
   - At most `[validation] max_blob_bytes` (default 4 GiB − 1); a larger
     push is stopped while it transfers
   - A ZIP holding an OpenTDF manifest: `manifest.json` with the payload in
     the member `payload.url` names (other members, such as HLS playlists
     and fMP4 segments, are allowed), or the legacy `0.manifest.json` +
     `0.payload`
   - Each required attribute is named in the policy's `dataAttributes`, exactly
     (an FQN without `/value/…` accepts any value of that attribute)
   - Optional assertion signature verification
3. Valid blobs are stored in S3, keyed by BLAKE3 content hash. Ingest reads
   the blob from a file and streams it to S3; it never holds it in memory.
   It also computes the blob's BAO outboard (the hash tree that lets a peer
   verify each chunk group of a ranged read) and uploads it to
   `outboards/<hash>` before the blob. So `GET /blobs/<hash>` answering 200
   means the blob can be served. An upload that fails is retried twice (after
   1 s and 5 s) before the publish fails; the publisher pushes again.
4. Any peer can retrieve blobs (or verified byte/chunk ranges for streaming
   individual video segments out of a TDF) by hash — the TDF encryption layer
   handles access control. A fetch (get or get_many) is answered straight from
   S3: the node writes the blob's size, then the BAO encoding of the requested
   ranges, read from `blobs/<hash>` through bounded range GETs covering only
   the requested chunk-group spans and `outboards/<hash>` (held in a bounded
   64 MiB in-memory LRU cache for active streams). The node keeps no copy of
   blob data, and the peer verifies every 16 KiB chunk group against the hash.
   Only single blobs are pushed or fetched; hash sequences are refused, and so
   are observe requests and a get_many over 64 hashes.
5. The local iroh store only stages pushes. A push is pending until ingest
   is done with it, and the store's garbage collector (every `[iroh]
   gc_interval_secs`, default 60) deletes every stored blob no pending push
   needs. Nothing local is ever served.

A fetch is refused with an iroh-blobs error code:

- `ERR_PERMISSION` (1) is final: the hash is blocked, S3 has no such blob, or
  its S3 object turned out not to match the hash.
- `ERR_LIMIT` (2) means try again: S3 did not answer (a HEAD takes over 10 s,
  or a GET sends nothing for 30 s), the blob's outboard is being computed, or
  256 fetches are running. A transfer S3 breaks off part-way is reset with
  `ERR_LIMIT` too, and so is one whose fetcher stops reading for 60 s.

A blob ingested before outboards were stored has none. The first fetch of it
is answered `ERR_LIMIT` while the node computes the outboard by streaming the
blob from S3 once and stores it; the next fetch is served.

Creators publish a catalog of their recordings as an encrypted document
(a ZTDF envelope) the node stores by hash, behind the creator's
passkey-signed pointer. The contract between the node, the Creator app and
the iOS viewer is [docs/creator-catalogs.md](docs/creator-catalogs.md).

## Build

```bash
cargo build --release
```

## Configuration

Create a config file (TOML):

```toml
[iroh]
bind_port = 11204
# Public ip:port addresses peers can dial directly, reported by GET /node
# (the node cannot see its elastic IP itself). Default: none.
public_addresses = ["3.91.18.97:11204"]
# A push whose connection receives less than 64 KiB in this many seconds is
# closed, then checked like an aborted transfer: a peer can stop sending
# without closing.
push_stall_secs = 120
# How often the store's garbage collector deletes staged pushes that ingest
# is done with. Default 60.
# gc_interval_secs = 60

[s3]
bucket = "my-tdf-store"
region = "us-east-1"
# S3-compatible stores (LocalStack, MinIO). AWS_ENDPOINT_URL also works.
# endpoint_url = "http://127.0.0.1:4566"
# force_path_style = true

[validation]
required_attributes = [
    "https://example.com/attr/storage/value/permanent"
]
# Larger pushes are refused, and stopped while they transfer. Memory does
# not bound this; disk does (see Deploy). Default 4294967295
# (4 GiB − 1, the viewer's limit).
max_blob_bytes = 4294967295
# Pushes validated and uploaded at once, each with a scratch copy on disk.
max_concurrent_ingests = 1

[validation.assertion]
enabled = false
trusted_public_keys = []

# HTTP API: creator catalogs, ingest confirmation, node identity. Catalog
# writes need an Arkavo CWT whose subject is the catalog's.
[http]
enabled = true
# 127.0.0.1 behind a TLS proxy on the same host (default 0.0.0.0).
bind_address = "127.0.0.1"
bind_port = 8090
cose_keys_url = "https://identity.arkavo.net/.well-known/cose-keys"
expected_issuer = "https://identity.arkavo.net"
# Catalog v2: the WebAuthn RP creators sign pointers with, and the IdP's
# passkey credential status route ("" skips the check; development only).
passkey_rp_id = "identity.arkavo.net"
passkey_status_url = "https://identity.arkavo.net/passkeys/credentials/{credentialId}/status"

# Optional: HTTPS terminated by the node itself (rustls, TLS 1.3 only).
# The plain listener above then binds to 127.0.0.1 only. On EC2,
# tdf-iroh-s3-cert-sync exports the exportable ACM certificate into these
# files at boot, right after the node starts, and then every 12h; the node
# reloads them when they change.
[http.tls]
bind_port = 443
cert_path = "/etc/tdf-iroh-s3/tls/fullchain.pem"
key_path = "/etc/tdf-iroh-s3/tls/privkey.pem"
acm_certificate_arn = "arn:aws:acm:us-east-1:<account>:certificate/<id>"

# OpenTDF authorization service: catalog reads ask it, and so do
# [publishing] decisions = "pdp". Empty endpoint = fail closed (reads
# answer 502 decision unavailable).
#
# The platform REQUIRES an authenticated caller. Production: register a
# confidential OIDC client on the IdP and configure client_credentials —
# the node mints and refreshes its own short-lived service CWT (access
# tokens live ~1h; a static token would silently fail-close the catalog
# an hour after boot).
[catalog.authz]
endpoint = "https://platform.arkavo.net"
action = "read"
# Decision protocol. Default is AuthZEN Access Evaluations
# (GET {endpoint}/.well-known/authzen-configuration, then POST
# access_evaluations_endpoint with the catalog-node service CWT).
# No users on this catalog — hard cutover. Rollback:
# protocol = "opentdf-v2"
protocol = "authzen"
token_url = "https://identity.arkavo.net/oauth/token"
client_id = "catalog-node"
# The secret is read from the CATALOG_AUTHZ_CLIENT_SECRET environment
# variable when client_secret is unset here — preferred, so the
# long-lived credential never sits in the config file. (No shell-style
# ${VAR} expansion happens inside this file.)
# client_secret = "..."
# reader_audience must be in the aud of a token that reads a catalog
# (default shown; "" disables the check).
reader_audience = "https://platform.arkavo.net"
# environment_region is asserted by this node as an environment NPE in the
# decision entity chain; clients can never supply environment claims.
environment_region = "us-east-1"
# Entity presentation. "claims" (default) sends an entityChain. Over
# opentdf-v2 the person goes as the token they presented
# (arkavo_subject_token) and each device as its DeviceCheck token; the
# platform verifies both. That needs a platform whose composite resolver
# reads arkavo_subject_token, and caller tokens whose aud names the
# platform. Over authzen the person goes as claims this node verified.
# "token" sends entityIdentifier.token, for JWT IdPs only.
#
# "claims" is the default. With protocol = "opentdf-v2" the node refuses
# to start with entity_mode = "token": its callers' tokens are CWTs, which
# the platform would reject on every decision.
entity_mode = "claims"
```

The IAM role needs read and write on `blobs/` and `outboards/` (fetches
read both; ingest writes both). It needs the same on `manifests/`: the
catalog publish checks read a recording's manifest, and the manifest write
is best-effort (a failure is logged and never masks a successful blob
ingest; re-pushing the content repairs it). Creator catalogs need
`s3:PutObject` and `s3:GetObject` on `catalog-documents/`, and for catalog
v2 also on `catalog-outboards/`, `catalog-indexes/`, `catalog-pointers/`
and `catalog-transitions/` (index, pointer and transition writes are
conditional: `If-Match` / `If-None-Match`; a publish reads the stored
index record and transition back when its create finds one). It needs
`s3:PutObject`, `s3:GetObject` on `moderation/` when the publishing gate
is on, which includes the owner records' conditional creates. It also
needs `s3:ListBucket` on the bucket itself, without a prefix condition:
without it S3 answers a missing key with 403, and the node reports unknown
hashes as 502 `storage unavailable` instead of 404. The node never
deletes. The operator commands (`claim-owners`, `release-owner`,
`sweep-deletions`, `request-deletion`) run with operator credentials, not
the node's role: their permissions are in
[docs/publishing-and-moderation.md](docs/publishing-and-moderation.md)
under IAM and IAM for deletion.

## HTTP API

With `[http]` enabled the node serves the routes below. TLS terminates in
the node when `[http.tls]` is set (below), or in a proxy in front of it.
Every error body is `{"error":"<message>"}`, except that an ungated node
answers `POST /publish/sessions` with 404 and an empty body. The creator catalog routes are
specified in [docs/creator-catalogs.md](docs/creator-catalogs.md).

| Route | Access | Purpose |
|---|---|---|
| `GET /healthz` | public | Liveness. |
| `GET /node` | public | `{"endpointId","relayUrl","directAddresses","maxBlobBytes"}`: the iroh endpoint publishers push to, and the largest archive ingest accepts. |
| `GET /blobs/{hash}` | public | `{"hash","size"}` once a pushed TDF is ingested and servable; 404 until then, or if refused or blocked. |
| `GET /catalog-documents/{hash}` | public | A stored catalog envelope (a ZTDF), byte for byte (`ETag`, cached 5 minutes, `If-None-Match` → 304). |
| `PUT /v2/catalogs/{sub}` | publisher CWT + passkey | Publish a catalog: the envelope, its passkey-signed pointer bundle and its clear index ([docs/creator-catalogs.md](docs/creator-catalogs.md#catalog-v2-passkey-signed-catalogs-over-iroh)). |
| `GET /v2/catalogs/{sub}` | any Arkavo CWT | The creator's signed pointer bundle, if the decision service entitles the reader to the envelope's attribute (403 otherwise); the envelope is then fetched over iroh by hash. |
| `POST /publish/sessions` | publisher CWT | Gated nodes only (404, empty body, when ungated); see below. |

```bash
# Resolve a creator's catalog (the signed pointer bundle), then fetch the
# envelope it names
curl -H "Authorization: Bearer <cwt>" https://iroh.arkavo.net/v2/catalogs/<sub>
curl https://iroh.arkavo.net/catalog-documents/<catalogHash>
```

`<sub>` is the CWT's `sub` exactly as minted; the node never canonicalizes
it. Recordings themselves are fetched over the Iroh blobs protocol by hash.

On a node with `[publishing] required = false`, writes still need a token
that verifies; the entitlement, service-token and suspension checks are
skipped, and nothing is blocked.

TLS terminates in the node when `[http.tls]` is set, and only TLS 1.3 is
offered: a TLS 1.2 client is refused in the handshake. HTTP/2 requests may
carry up to 256 KiB of headers (hyper's default is 16 KiB), room for a CWT
naming many Patreon memberships plus its device tokens. The ACM certificate
must be requested with `--options Export=ENABLED`, and the instance role
needs `acm:ExportCertificate` on it. The systemd unit grants
`CAP_NET_BIND_SERVICE` so the service user can bind 443.

## Publishing and moderation

Publishing is gated by default (`[publishing] required = true`).

- A tag or catalog write needs the Arkavo creator-publishing entitlement in the CWT.
- An iroh push is accepted only from an endpoint that first opened a publish session with `POST /publish/sessions`.
- Operators suspend creators and block content hashes through `/moderation/*`.

See [docs/publishing-and-moderation.md](docs/publishing-and-moderation.md).

## Run

```bash
./target/release/tdf-iroh-s3 --config config.toml
```

## Deploy

`packer/ami.pkr.hcl` builds an Amazon Linux 2023 arm64 AMI around a
prebuilt binary. It requires `binary_s3_uri` (the gzipped binary in S3)
and `iam_instance_profile` (a build-instance profile that can read it),
for example from a `-var-file`. A systemd unit runs it with
`--config /etc/tdf-iroh-s3/config.toml`; on first boot the bootstrap
script writes that file from EC2 user-data when it does not exist.

The AMI also runs the CloudWatch agent, which sends the journal of
`tdf-iroh-s3` and `tdf-iroh-s3-cert-sync`, including systemd's lines about
them (exits, restarts), to the CloudWatch Logs group `tdf-iroh-s3`, one
stream per instance ID, so the logs outlive the instance. The agent creates
the group with a 90-day retention, so the instance role needs
`logs:CreateLogGroup`, `logs:PutRetentionPolicy`, `logs:CreateLogStream`,
`logs:PutLogEvents` and `logs:DescribeLogStreams` on it. Without them the
node runs as before and the agent logs its own errors.

On the server's disk the journal is kept for at most about 15 days, and up
to 500 MB (`packer/files/journald-retention.conf`), which can remove lines
sooner. This covers every unit: lines the agent doesn't ship, SSH logins
included, exist only there. A stopped server deletes nothing.

Everything the node serves lives in S3, so replacing an instance loses
nothing, and several nodes can serve one bucket. The data volume only
stages pushes: keep at least (pushes expected at once +
`max_concurrent_ingests`) × `max_blob_bytes` free. On a reflink-capable
filesystem (XFS with `reflink=1`) the ingest scratch copies take no space,
so drop the `max_concurrent_ingests` term. The endpoint ID
comes from `[iroh] secret_key_param`, not the instance; keep it stable if
clients pin it.

Operator runbooks for a particular deployment live outside this
repository (`production/` is gitignored).

## Test

```bash
cargo test
```

CI runs these on every pull request and push to `main`; run them before
opening a pull request:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit            # ignores, each with its reason, are in .cargo/audit.toml
```

The minimum supported Rust version is 1.100 (`rust-version` in `Cargo.toml`).

The test CLI drives a running node:

```bash
cargo run --bin tdf-iroh-s3-test -- --help
# create-tdf, push, push-raw, fetch, publish-session, publish

# Creator's flow against a node: session (if gated), push, wait for ingest
cargo run --bin tdf-iroh-s3-test -- publish -n <endpointId> --addr <ip:port> \
  --url http://127.0.0.1:8090 --token-file token.txt -d recording.tdf

# Stream a single segment or list members from a remote TDF without downloading it whole
cargo run --bin tdf-iroh-s3-test -- fetch -n <endpointId> --addr <ip:port> \
  --hash <blake3> --list-members
cargo run --bin tdf-iroh-s3-test -- fetch -n <endpointId> --addr <ip:port> \
  --hash <blake3> --member video-segment0.m4s -o video-segment0.m4s
```

`publish-session` and `push-raw` take `--secret-key-file` so both use the
same endpoint key, which a gated node's publish session requires.
`examples/mint_test_idp.rs` emits a local key set and creator token for
running against a node with `cose_keys_url` pointed at it, and
`[s3] endpoint_url` + `force_path_style` run the node against LocalStack.

## Contributing

Issues and pull requests are welcome. Keep a pull request to one change, with
tests, and make sure the checks under [Test](#test) pass. Interfaces other
apps depend on are specified in [docs/](docs/); a change to one updates its
document in the same pull request.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
