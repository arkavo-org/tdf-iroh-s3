<!-- Guidance for .github/workflows/claude-code-review.yml, read from the base branch. -->

# Review guidance: tdf-iroh-s3

Read CLAUDE.md, especially the data flow and the module descriptions.

- Nothing is served or stored before its checks pass: publisher gate, size limit, structure,
  attributes, assertion and hash. A refused or failed push leaves no blob in S3.
- Ownership: the first account to push a hash owns it and is never overwritten. Check races between
  instances, since each keeps its own memory and shares only S3.
- Deletion and garbage collection may remove only what no pending push, owner or catalog needs.
  Check the lease, retries and a crash at each step.
- Refusals are a protocol: `Permission` (ERR 1) is final and `ERR_LIMIT` (ERR 2) means "try again". A temporary
  failure must not become a permanent refusal, or the reverse.
- Decisions about access fail closed, and no response names another account.
- Peers are untrusted. Check limits on size, count, time and concurrent transfers.
