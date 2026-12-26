# Creator publishing and moderation

This covers [tdf-iroh-s3#17](https://github.com/arkavo-org/tdf-iroh-s3/issues/17). The decisions behind it are recorded on that issue:

- Publishing needs the Arkavo creator-publishing entitlement.
- Pushes are authenticated, not only tag writes.
- Operators can suspend creators and block content.

The settings live under `[publishing]`. The gate is **on by default**.

## Publishing

A publisher's CWT must:

- be verified against the node's key set and `[http] expected_issuer`;
- carry `aud` = `[publishing] audience` (default `arkavo`, the identity.arkavo.net passkey token);
- live at most an hour: `exp - iat` of 3600 s or less. Every token identity mints for a person lives at most an hour except its registration token, which lives about 99 years and stays valid after the account is deleted. This also holds on a node with `[publishing] required = false`;
- list `[publishing] entitlement` in `arkavo_entitlements`. The default is `https://patreon.arkavo.com/attr/arkavo-creator/value/publish`, issued by authnz-rs#91;
- name a person, not a service client (`client:*`);
- name a subject that is not suspended.

### Who decides: `[publishing] decisions`

The node always authenticates the publisher (the checks above, except the entitlement). Who decides whether the subject may publish depends on `decisions`:

| Value | Who decides |
|---|---|
| `local` (default) | This node: the entitlement must be in `arkavo_entitlements`. |
| `shadow` | Both. The local answer is enforced, and the decision service's answer is logged next to it (`Publish decision shadow: agrees` / `disagrees`). |
| `pdp` | The platform's decision service at `[catalog.authz] endpoint` (tdf-iroh-s3#35). Its answer replaces the entitlement check. Refusals: deny is 403 `publishing not permitted`; no decision (error, timeout) is 503 `decision service unavailable`. Publishing fails closed. |

**The request.** The node sends one AuthZEN evaluation through the same client as the catalog: action `publish` (not the catalog's `[catalog.authz] action`) on a resource of type `publisher`, carrying `[publishing] entitlement` as its `attribute_value_fqns`. Per draft-arkavo-authzen-cwt-00, the entity chain is:

1. the verified person;
2. each device presented in repeated `X-Entity-Token` headers (DeviceCheck CWTs: `aud` `arkavo:devicecheck`, bound to the person), sent with its CWT as `token` for the platform to verify (arkavo-rs#97). A device token that fails verification is 401 in `pdp`; in `shadow` it only means the decision service isn't asked (`Publish decision shadow: chain refused`); in `local` they are ignored;
3. the environment (`[catalog.authz] environment_region`).

At most 4 entities: a request with more than two `X-Entity-Token` headers is 400 `at most 2 device tokens`. The platform withholds the grant from a suspended account, and devices narrow it as its policy says.

With `[catalog.authz] protocol = "opentdf-v2"` the node asks the platform's `GetDecisionMultiResource` directly: action `publish` on the entitlement FQN (no resource type); the person as the token they presented, unchanged and alone (`arkavo_subject_token`), which the platform verifies itself (signature, issuer, `exp`, and an `aud` naming the platform); each device as its DeviceCheck CWT alone (`arkavo_device_token`), which the platform verifies and binds to the person by `iss` and `arkavo_account_id` (a device that doesn't bind denies the whole chain); the environment's `region`. `entity_mode` must be `claims`. A permit with a required obligation is a deny; a resource the platform leaves unanswered, or answers neither permit nor deny, is no decision (refused as unavailable), so a response the node can't read never reads as everyone denied. The shadow and failure log lines name no subject.

`tdf-iroh-s3 --config <file> probe-decision --fqn <attribute value FQN> [--action read|publish] [--account-id <uuid>]` asks the configured decision service one question the way the node does (its protocol, its service credential, its environment) for a synthetic person. Over `opentdf-v2` that person is a placeholder token no issuer signed, always denied, or the token in the environment variable `PROBE_PERSON_TOKEN`. Over `authzen` it is `tdf-iroh-s3-probe` with no entitlements. It prints `permit`, or `deny` and the platform's reason, and exits 1 if the service doesn't answer. A deny is the expected answer: it shows the node's credential is accepted and the response parses. `--account-id` (`authzen` only) gives the person that `arkavo_account_id` (a lowercase UUID), to check a grant to every signed-in person; use one identity never assigns. Run it on a new instance before it takes traffic.

**Pushes.** The decision service is asked when a session opens, not for each push (tdf-iroh-s3#44). A session it permitted stores the chain it was decided with, never a token; one it denied or wasn't asked about stores none. A push on a permitted session is accepted until the session expires, at most `session_ttl_secs` later, whatever the platform says in between. So a suspension made at the platform, a device revoked or an entitlement changed stops pushes from the next session; a local suspension or a block stops them at once. A session read back from the store is held at most `session_ttl_secs`, whatever its record's `expiresAt`, and in `pdp` its stored chain's person must be its subject. Since a stored session record alone authorizes pushes, the node tags it with a key only it holds, so write access to the store can't make one (tdf-iroh-s3#46; see below). In `pdp` a push is refused when its session has no stored chain (`NoSession`): it was opened while decisions were local, or is missing or expired.

**Configuration.** `shadow` or `pdp` without a `[catalog.authz] endpoint` is a startup error. Local suspensions still apply in every mode until the platform's suspension check is live. In `shadow` a suspended subject's session request is still asked and logged before the suspension refuses it, so the platform's answer for a suspended account can be checked.

### 1. Open a publish session for the iroh endpoint that will push

The caller must prove it holds the endpoint's key. It signs the following bytes with its iroh secret key (Ed25519, `SecretKey::sign`):

```text
tdf-iroh-s3 publish-session v1\n<endpointId>\n<blake3-hex of the bearer token string>\n<timestamp>
```

`timestamp` is Unix seconds and must be within 300 s of the node's clock. Binding the bearer token means a captured signature can't be reused with another subject's token.

```bash
curl -X POST https://iroh.arkavo.net/publish/sessions \
  -H "Authorization: Bearer <cwt>" -H "Content-Type: application/json" \
  -d '{"endpointId":"<endpoint id>","timestamp":<unix>,"signature":"<128 hex chars>"}'
# 201 {"endpointId":"…","subject":"<sub>","expiresAt":<unix>}
```

A signature that doesn't match `endpointId` returns 403. A stale timestamp or a malformed signature returns 400.

The session lasts `[publishing] session_ttl_secs` (default 900).

- The node accepts iroh pushes only from an endpoint with a live session, and only while its subject is not suspended.
- Any other push is refused with a permission error, and nothing is stored.
- Once a push is ingested, the first pusher's subject is recorded at `moderation/publishers/<hash>`, and a push of another account's recording is refused (see [Ownership](#ownership)).
- Each session is also stored at `moderation/sessions/<endpointId>` as `{"kid", "record", "tag"}`. `record` is `{"endpointId", "subject", "expiresAt"}`, plus `chain` when decisions aren't local (see above). A node that receives a push from an endpoint it holds no session for reads this record (5 s timeout) before refusing. So a session opened on one instance holds for a push that reaches another, during an instance replacement or after a restart (#32). A record that has expired, names another endpoint, can't be read, or can't be fetched in time counts as no session.
- `tag` is the keyed BLAKE3 hash, in hex, of `record`'s exact bytes. The key is derived from the node's secret key (`[iroh] secret_key_param`, shared by every instance and never rotated), and `kid` is the first 8 bytes of the key's BLAKE3 hash, in hex. A record without a tag, tagged by another key, or edited after tagging counts as no session, and the node logs a warning with the endpoint ID only (#46). So records written before #46 are refused once: a session opened on an older node must be opened again on a newer one. A node with an empty `secret_key_param` has a new key each start, so its stored sessions don't survive a restart. At most 16 lookups run at once; a push that finds them all busy is refused. An endpoint whose lookup found no live session is refused for 10 s without another lookup. So a peer without a session can't make the node send S3 a request per push.
- If the node can't store a session, `POST /publish/sessions` still succeeds. The session then holds only on the instance that opened it, and the node logs `Publish session not stored`.
- Session records are overwritten per endpoint and never deleted. An S3 lifecycle rule on `moderation/sessions/` keeps the prefix small: expire objects after 1 day. On a versioned bucket, every overwrite also keeps the old version, so expire noncurrent versions after 1 day as well.

### 2. Publish the catalog

Use `PUT /v2/catalogs/<sub>` ([creator-catalogs.md](creator-catalogs.md)). It requires the entitlement, an unsuspended subject, and content that is not blocked.

### When a membership lapses

When the membership lapses, the entitlement disappears from new tokens (authnz-rs#91). New sessions and tag writes are then refused. Published content stays up until a moderator blocks it.

### Creator app impact

The Creator app must open a session before each push. Until it does, pushes to a gated node are refused. Set `required = false` only on development nodes.

## Ownership

The first account to push a recording owns it. Its owner record is `moderation/publishers/<hash>`, `{"hash","subject","endpointId","at"}` with `subject` in canonical form. It is created only if none exists (`If-None-Match: *`) and never overwritten. On a node with `required = false` no owner is recorded and nothing in this section applies.

- **First push owns.** Once a push is ingested, the node creates the record for the session's subject. If two first pushes race, the first create wins. A create S3 answers 409 (another create of the record still in progress) is sent again, three attempts in all; still 409, it has failed. If the create fails, the node logs it and the recording stays unowned; its next push claims it (that push skips the upload, since the blob is already there).
- **Push refusal.** Before accepting a push, the node reads the hash's owner record, after the session, suspension, block and decision checks. A record naming another subject refuses the push with a permission error. So does a record that can't be read or parsed, or a check over 5 s: the check fails closed. At most 16 owner lookups run at once (a bound of their own, apart from the session lookups'); a push that finds them all busy waits for one, and the wait counts toward the 5 s. A record naming the pusher, or no record, lets the push through.
- **Publish refusals.** `PUT /v2/catalogs/<sub>` reads each listed recording's owner record ([creator-catalogs.md](creator-catalogs.md#put-v2catalogssub-publish)):
  - an entry another account owns: 403 `recording belongs to another account`;
  - else an entry with no owner: 422 `recording has no owner: push it again`, and pushing it again claims it;
  - both carry `contentIDs`, the `contentID` of every entry refused, sorted;
  - an owner record that can't be read or parsed: 502 `storage unavailable`.
- **Pre-check.** `GET /publish/recordings/<hash>` ([creator-catalogs.md](creator-catalogs.md#get-publishrecordingshash-who-owns-a-recording)), authorized as `POST /publish/sessions` and `PUT /v2/catalogs` are, answers `{"hash":"<hash>","owner":"you" | "another account" | "none"}`. It never names the other account. Creator asks it before the passkey prompt, and after a failed push to explain it.

A recording without an owner arises only when its record's create failed, an operator released it, or it predates publish sessions and no catalog listed it at the backfill.

### `claim-owners`: the backfill

Run it before ownership is enforced, so existing catalogs keep publishing. It reads every pointer (`catalog-pointers/`) and every index record (`catalog-indexes/`); a live index is the index record of the catalog a pointer names. For each payload hash a live index lists:

- an owner record names the only account that lists it: owned, nothing to do;
- no record, and exactly one account lists it: claim it, creating the record for that account with `"endpointId":"claim-owners"`;
- more than one account lists it, or the record names an account that doesn't list it: a conflict, reported, nothing written.

Accounts compare in canonical form, so the pointers `arkavo:<uuid>` and `<uuid>` are one account. Hashes no live index lists are left alone: the next push claims them. Anything it can't read or parse (a pointer, an index record, an owner record) stops it before it writes anything.

```bash
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml claim-owners          # dry run
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml claim-owners --write  # creates the records
```

It prints one line per claim (`would claim <hash> <subject>`, or `claimed <hash> <subject>` with `--write`), one per conflict (`conflict <hash>: listed by <a>, <b>; owner <c>`, or `; no owner record`), then the counts (`<n> owned, <n> would claim, <n> conflicts`, with `claimed` under `--write`). It exits 1 if there is any conflict. With `--write` it still claims every hash that isn't a conflict. A record that appears between the read and the create (a push claimed the hash meanwhile) is logged, not claimed; the next run reads it.

The switch waits until the dry run reports no conflicts. To resolve one, whichever applies:

- the record names an account that doesn't list the hash: release it, `release-owner --hash <hash> --subject <owner> --reason <why>` ([`release-owner`](#release-owner));
- more than one account lists the hash: have all but one of them drop it from their catalogs, keeping the account the record names if it names one of them.

Then run the dry run again. Once it reports no conflicts, run it with `--write`, and once the node is deployed, the dry run again.

### `release-owner`

```bash
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml release-owner \
  --hash <hash> --subject <sub> --reason "account deleted, catalog not emptied"
```

It deletes the hash's owner record, every version and delete marker, only if the record names `<sub>` (compared in canonical form). The next push of the recording claims it. Use it for an account deleted without emptying its catalog. `--reason` is required, and printed, not stored.

- Released: `released <hash> from <sub> (<n> versions): <reason>`.
- Not released, exit 1: `not released: <hash> is owned by <owner>, not <sub>`, or `not released: <hash> has no owner record`. A record it can't parse is kept, and the command fails.

### IAM

- **The instance role** needs `s3:PutObject` on `<prefix>moderation/publishers/*` for the owner records' conditional creates (`If-None-Match: *`), and `s3:GetObject` there for the push and publish checks.
- **Operators running `claim-owners` or `release-owner`** need `s3:ListBucket`, `s3:ListBucketVersions`, `s3:GetObject`, `s3:PutObject` and `s3:DeleteObjectVersion`, and the node's config for the bucket and prefix.

## Moderation (operators)

Operators authenticate with a service CWT:

- `sub = client:<id>`;
- role `service-account`;
- `aud` containing `<id>`;
- `<id>` listed in `[publishing] operator_client_ids`.

The authnz-rs `client_credentials` grant mints such tokens. If the list is empty, these routes answer 503.

| Route | Effect |
|---|---|
| `PUT /moderation/suspensions/{subject}` `{"reason","reportId"?,"hideCatalog"?}` | Refuses the subject's sessions, pushes and catalog publishes. With `hideCatalog`, `GET /v2/catalogs/{subject}` and `GET /catalog-documents/{hash}` for the subject's documents return 404. |
| `DELETE /moderation/suspensions/{subject}` | Lifts the suspension. |
| `PUT /moderation/blocks/{hash}` `{"reason","reportId"?,"owner"?}` | Takedown: iroh pushes of the hash are refused, and so are iroh get and get-many requests for it (a get-many that names it among other hashes is refused whole). Observe requests are always refused. No catalog may list it (403 `content is blocked` on `PUT /v2/catalogs`), and a blocked catalog envelope reads as no catalog (404). `owner` guards a block against a wrong report: see [Block owner check](#block-owner-check). |
| `DELETE /moderation/blocks/{hash}` | Lifts the block. |
| `PUT /moderation/blocks/catalogs/{subject}` `{"reason","reportId"?}` | Blocks the creator's catalog: `GET /v2/catalogs/{subject}` returns 404, and so does `GET /catalog-documents/{hash}` for any document the subject owns; iroh fetches of those documents are refused. The moderation client writes one when it suspends a creator (tdf-iroh-s3#35). Stored at `moderation/catalog-blocks/<subject>`. |
| `DELETE /moderation/blocks/catalogs/{subject}` | Lifts the catalog block. |
| `GET /moderation/suspensions`, `GET /moderation/blocks`, `GET /moderation/blocks/catalogs` | Active records. |

```bash
curl -X PUT https://iroh.arkavo.net/moderation/blocks/<hash> \
  -H "Authorization: Bearer <service cwt>" -H "Content-Type: application/json" \
  -d '{"reason":"hate speech","reportId":"6f9619ff-8b86-d011-b42d-00c04fc964ff","owner":"arkavo:<creator uuid>"}'
```

#### Block owner check

A report names the recording by its `payloadHash`, which comes from the reporter, so a block names the creator the report names too. The node checks `owner` against the recording's owner record (`moderation/publishers/<hash>`, [Ownership](#ownership)) before it writes anything:

| `owner` | Answer |
|---|---|
| A subject (`arkavo:<uuid>` or bare), and the owner record names it (compared canonically) | 200 with the block, which records `owner` (canonical) and `"ownerCheck":"passed"` |
| A subject, and the owner record names another | 409 `recording belongs to another account`. The answer never names the real owner. |
| A subject, and the hash has no owner record (a catalog envelope, or a recording pushed before ownership and never claimed) | 409 `recording has no owner` |
| A subject, and the owner record can't be read or parsed (5 s) | 502 `storage unavailable` |
| Not a valid subject | 400 `invalid owner` |
| `null` | 200 with the block, unchecked, recorded as `"ownerCheck":"skipped"`. Only for a human operator, after a checked call answered 409 `recording has no owner`, for content that must come down at once. Automated enforcement never sends it. |
| Absent | 200 with the block, unchecked and without `ownerCheck` (until `owner` becomes required) |

A refused block writes nothing. The block's audit event carries `owner` and `ownerCheck` too. A creator's whole catalog, envelopes included, comes down with the catalog block below, not with an owner-checked block. `owner` is refused on suspensions and catalog blocks (400 `owner applies to blocks`).

The rollout comes in two steps: this one accepts `owner` and checks it when present; the next refuses a block without the key (400 `owner required`), once arks and its runbook always send it. `null` stays the explicit skip.

Subjects compare in canonical form: `arkavo:<id>` and a bare `<id>` are the same account. A suspension or catalog block is stored under the bare `<id>`, which must be canonical itself, as the sweep's strict read requires of the key ([`sweep-deletions`](#sweep-deletions), step 1): a `PUT` for `arkavo:arkavo:<id>`, whose canonical form `arkavo:<id>` isn't, is refused with 400 `invalid subject` before anything is written, as is a subject that isn't valid (`a..b`).

### Audit

Each suspension, block or catalog block is stored as a JSON object under `moderation/suspensions/<subject>`, `moderation/blocks/<hash>` or `moderation/catalog-blocks/<subject>`. The object records who set it, when, why and the report ID.

- Lifting one sets `liftedBy` and `liftedAt` instead of deleting it.
- Those objects hold only the current state, so every suspend, block and lift also writes an immutable event under `moderation/audit/<suspensions|blocks|catalog-blocks>/<key>/<ns timestamp>`, as `{"action", "record"}`. A re-suspension or re-block never loses the earlier record.
- Each change is also logged with an `audit` field.

### Propagation

- Records are read before the node starts, and **startup fails if they cannot be read**.
- They are then re-read every `moderation_refresh_secs` (default 30), so changes made through another node, or directly in S3, apply without a redeploy.
- A failed refresh keeps the last view, so a storage error never lifts a suspension.

### Not included

- **Deleting stored bytes on a block.** A block stops distribution and keeps the blob, its outboard and its manifest in S3 while it stands. To delete a blocked recording, an operator runs `request-deletion --hash`, then the sweep ([Deletion requests](#deletion-requests-operators)). A blocked catalog envelope is kept until its block is lifted.
- **Resolving a report's `contentId` to hashes.** That waits for the frozen catalog schema, so a takedown names payload hashes.
- **Consuming arkavo-rs's NATS `moderation.actions.*` events.** That NATS is not reachable from EC2. arkavo-rs or a moderator calls this API.

## Deletion requests (operators)

A recording its owner drops from their catalog is deleted from S3, every version, within 30 days of the publish that dropped it, or later if they push it again: a push restarts the 7-day grace. So is a superseded catalog envelope, which carries every entry's metadata TDF, titles included. The creator's passkey-signed publish is the request; an operator-run sweep does the deleting. What Creator sees is in [creator-catalogs.md](creator-catalogs.md#removing-a-recording). The design is `docs/superpowers/specs/2026-11-13-deletion-requests-design.md`.

### What a publish records

Hide from Catalog publishes the catalog without the entry, and an account deletion through Creator publishes an empty one; there is no other deletion route. Each `PUT /v2/catalogs/<sub>` writes a transition at `catalog-transitions/<sub>/<seq, 20 digits>-<pointer digest>` (`<sub>` as in the pointer key; never served), after the envelope's index record and before the envelope, its outboard and the pointer ([write order](creator-catalogs.md#put-v2catalogssub-publish)):

```json
{"subject":"<sub>","seq":8,"catalogHash":"<new>","pointer":"<digest>","base":{"seq":7,"catalogHash":"<old>","pointer":"<digest>"},"at":<unix secs>,"dropped":["<hash>"],"added":["<hash>"]}
```

- `base` is the stored pointer the publish replaces, `null` when there was none. `pointer` digests are the SHA-256 of the signed pointer bytes.
- `dropped`: the recordings in the served base's index that the new index doesn't list, less those blocked at the time and those whose owner record doesn't name the publisher. A base `GET` doesn't serve (its envelope blocked, its owner catalog-blocked or suspended with `hideCatalog`, a pointer from before envelopes) drops nothing.
- `added`: the recordings the new index lists and the base's index doesn't.

The publish writes no request. The sweep acts only on a committed transition, one reachable from a current pointer through `base` links. The pointer write is conditional on the base, so a publish that lost the race leaves a transition nothing reaches. The transition is created only if none is under its key (`If-None-Match: *`), and its key names one signed pointer. One already there came from the same pointer sent before: a retry, a duplicate, or an attempt over a base that has moved since. The node then reads the stored pointer. If it is still the one this publish read, the transition is replaced with this publish's (its base, its `dropped`, a fresh `at`), only if it is unchanged since read (`If-Match`; otherwise 502). If it has moved, the transition is kept and the publish answers 502 `storage unavailable`. The pointer write is conditional on that same stored pointer, so a publish that commits wrote or replaced the transition under its key while the pointer was its base: the transition a committed pointer reaches always names the base it replaced. Its `at` and `dropped` are the last writer's over that base: two copies racing over the same base can leave the losing copy's values, seconds apart.

### The grace and the daily sweep

A dropped recording falls due 7 days after the publish that dropped it, and a superseded envelope 7 days after it was replaced. An envelope's 7 days are counted from its request, not from its files: one written during the wait can go younger than 7 days. A publish that lists the recording again before then cancels the request; nothing else does. Pushing the recording again after the drop restarts the 7 days from the push, whether a catalog lists it or not. The first sweep after a publish folds its transition, and the first sweep once a request is due deletes it. With a daily sweep that is about 8 days. A push restarts them, so then it is about 8 days after the push, or 15 days after the drop when the push came within the drop's first 7 days.

**The 30-day promise depends on `sweep-deletions --delete` running.** The node doesn't run it: schedule it daily, with an alarm for a failed or missed run.

### Deleted accounts

When a person deletes their account, identity tells nobody. `sweep-deletions` asks instead: with `[deletion] accounts_table` set, a run looks up every account that has anything stored (a pointer or transition, old versions under a delete marker included; an index record, owner record or deletion request) in identity's DynamoDB account table, in the `[s3]` region.

```toml
[deletion]
accounts_table = "credentials"   # no [deletion] section: the check is off
```

It reads one row at a time, by the account's id (`GetItem`, key `user_id`), and only `user_id` and `deleted_at`:

| The table says | The run |
|---|---|
| `deleted_at` is there | erases the account's files, in this run |
| a row without `deleted_at` | changes nothing: the account is live |
| no row | keeps everything and reports `kept account <sub>: no account record` |
| anything else (an error, access denied, a malformed row, no answer in 30 s) | aborts before it changes any record or file |
| no row for any of the accounts | aborts before it changes any record or file: it is the wrong table. A service client has no row either: where only service clients have published, every run aborts, so remove the `[deletion]` section until a person has published |

- **What goes, with no 7 days:** the account's pointers in every version, its publish history, its catalog envelopes (the last, empty one too), and every recording whose owner record names it, with that record. The run writes the requests `request-deletion --all` writes, marked `"accountDeleted": true`, and needs no catalog block or suspension. Marked requests are due only while the account reads deleted, whatever is blocked or suspended.
- **Looked up again** just before each item goes. A failed lookup there aborts the run at that item. The run trusts the table, item by item: each item goes on the lookups made up to that item, so a table needn't be wrong for a whole run to cost a live account its files. Wrong at the run's first lookup only, it costs nothing; wrong at the second too, the catalog's pointers; each further wrong lookup, one more recording, then one more envelope. The dry run before the first `--delete` is the check against that.
- **What stays:** a blocked recording or envelope while its block stands (a later run deletes it once the block is lifted), and every suspension, block, catalog block and audit record.
- **Until the next run** the catalog stays readable to those entitled to it: nothing hides it at the deletion itself. Run the sweep daily.
- **A wrong setting shows:** a blank or missing table name, a misspelt key, or a section the config file shouldn't have (`[deletions]`) stops the command. With no `[deletion]` section, the name put under another one included, the report starts with `accounts not looked up: no [deletion] accounts_table`.
- **If an account reads live again,** the pending marked requests are withdrawn, blocked and suspended or not: `account <sub>: live, <n> deletion requests withdrawn`. Identity never undoes a deletion, so this is the trace of a run that read the wrong table. An operator's own requests stay; `request-deletion` replaces a marked one with the operator's. The other way round, a deleted account's marked request replaces an operator's that is no longer in force (its block, or its catalog block and suspension, lifted), and a marked request that was carried out replaces an operator's record of an earlier deletion. A withdrawal brings neither back: after any withdrawal, run `request-deletion --all` again for an account whose takedown is still wanted.
  An envelope that a wrong run found superseded is found so anew, its 7 days starting then. One that another account stored and this account's pointer names gets no request while that pointer is there.
  The run finishes, then exits 1, so that a failed-run alarm fires: check the table's name.
- **If an account reads deleted, then otherwise, in one run,** nothing more of it goes in that run, whatever it reads next: `account <sub>: read as deleted, then not`. The run finishes, then exits 1. A dry run exits 1 too: don't run `--delete` until the table is explained.
- **If an account with pending marked requests has no row,** the run keeps them, reports the same line and exits 1, every time, until one of these:
  - The table's name was wrong: correct it. If the account is live, the next `--delete` run withdraws the requests and exits 1 once more; the one after exits 0.
  - The table is right and the account should stay: delete its records that have `"accountDeleted": true` under `deletion-requests/` by hand.
  - The table is right and the account should go: block its catalog, suspend it, and run `request-deletion --all` ([Creators who can't publish](#creators-who-cant-publish)). That replaces or removes every pending marked request of the account's. Its envelopes go at least 7 days after the next `--delete` run.
  - Removing the `[deletion]` section makes the runs exit 0, but it turns the check off for every account and leaves the marked requests undone. An envelope with one then isn't deleted, also once nothing names it, unless its owner publishes it again, which puts it under the normal rule: first settle each account in one of the ways above, or run `request-deletion --all` later for one that should go.

  Never run `request-deletion --all` for an account that should stay: it replaces the marked requests with an operator's, which don't need the account to be deleted.
- **If another account stored a deleted envelope again,** it is that account's: its document's owner or its index record says so (a publish stores the index record first), before the run and again just before each envelope goes. The old request, carried out or still pending, is forgotten (`stored by another account <item>`) and the envelope stays while a pointer names it, and at least 7 days. A catalog block, or a suspension that hides the catalog, holds every envelope whose document or index record names that account while the account isn't deleted, whoever the request names (`owner hidden`), unless `request-deletion --all` was run for the account. That release lasts while the account's `deletion-requests/subjects/` record does, which a run removes once the account's own files are gone, or once the block or the suspension is lifted: if an envelope is `owner hidden` for it later, run `--all` again. A block doesn't hold an older version of a document that another account has since stored again, with the same bytes: nothing current names the first account then. Where one of the two names a deleted account and the other a held one, the deleted account's file stays as long as that hold stands, and goes in the first run after it is lifted, once the 7 days are over. A document's owner with nothing else stored is looked up only then, twice: the hold ends if both say deleted, and the report names the account after the items (`account <sub>: deleted (…), 0 recordings`). If the account reads otherwise after reading deleted, for that envelope or a later one, the hold stands for the rest of the run, which exits 1 (`read as deleted, then not`). If the document's owner metadata is no account id and no pointer names the envelope, the run leaves it, reports `failed envelope <hash>: … is not a subject`, does everything else, and exits 1, until someone corrects or deletes the document. That holds while a deletion request tracks the envelope: with none, the whole run stops before it writes or deletes anything, every time until then. In the first hour after the envelope's deletion a run doesn't look yet: it says nothing of it and exits 0.
- **To turn the check off, remove the `[deletion]` section and keep the build.** An older build can't read a marked request: while one is stored, its `sweep-deletions` and `request-deletion` abort before they delete anything, every time. If an older build must run:
  1. With this build and the right table, run `sweep-deletions --delete`, then again more than an hour later, so that what is due goes and its records are verified and removed. The first run may exit 1, for requests it withdraws.
  2. Stop the daily job, so that no run of this build writes another marked request. Then delete by hand each record under `deletion-requests/` that still has `"accountDeleted"`.
  3. **Never edit the field out of a record.** Without it the record is an operator's request, and erases a live account's files while its catalog block and suspension stand.
- **What lands afterwards,** from a token issued before the deletion, goes in the next run.
- **The report** starts with a line per deleted account that still has something stored, before any item: `account <sub>: deleted (deletedAt <unix seconds>), <n> recordings`, `<n>` counting blocked ones too. Its items follow with everyone's (`deleted subject <sub>`, `deleted recording <hash>`, `deleted envelope <hash>`; `would delete` in a dry run).

### Commands

Each command needs the node's config (`--config`, for the bucket and prefix) and operator credentials ([IAM for deletion](#iam-for-deletion)). Subjects compare in canonical form: `arkavo:<uuid>` and `<uuid>` are one account, and request keys carry `<uuid>`.

Each prints its report on stdout and nothing else, so it can be piped or saved; its logs and errors go to stderr. `RUST_LOG` sets the log filter; without it, `info` with `aws_config` at `warn`, so the credentials the AWS SDK loads, access key ID included, aren't logged.

| Command | Use |
|---|---|
| `sweep-deletions [--delete]` | Daily: fold transitions into requests and delete what is due. A dry run without `--delete`. |
| `request-deletion --subject <sub> (--hash <hash>... \| --all) --reason <text>` | What the publish path can't request: blocked recordings, and everything a creator who can't publish published. |
| `claim-owners [--write]` | The ownership backfill, before the switch: [`claim-owners`](#claim-owners-the-backfill). |
| `release-owner --hash <hash> --subject <sub> --reason <text>` | Free a recording owned by an account deleted without emptying its catalog: [`release-owner`](#release-owner). It deletes only the owner record; `request-deletion` deletes the recording too. |

#### `sweep-deletions`

```bash
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml sweep-deletions           # dry run: reads and reports
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml sweep-deletions --delete  # writes and deletes
```

A run:

1. **Reads strictly** every pointer, index record, transition and deletion request, and the suspensions, blocks, catalog blocks and owner records it decides on (not sessions or audit records). Anything it can't read or parse aborts the run before it writes anything: exit 1, with `sweep-deletions aborted: <error>`, naming the key, on stderr. So do a `/2` pointer whose index record doesn't match its `indexHash`; a moderation record whose key isn't what the node writes (a canonical subject, `<uuid>` and not `arkavo:<uuid>`, for a suspension or catalog block; 64 lowercase hex characters for a block); and a transition whose subject's canonical form isn't canonical (`arkavo:arkavo:<uuid>`), since the fold keys its requests by that form.
2. **Folds** each pointer's committed transitions into requests, oldest first: a dropped hash makes `recordings/<sub>/<hash>` pending from that publish's time (the newest drop wins), an added hash cancels it, and a replaced envelope makes `envelopes/<hash>` pending. The folded transitions are deleted. A transition no pointer reaches, older than 7 days, whose subject's pointer has a `seq` at least its own, lost its publish and is deleted unfolded (`deleted transition <sub>/<name>: lost its publish`). So, at any age, is one whose account was deleted (a `deleted` `subjects/<sub>` record) and has no pointer under either key: a publish in flight when the sweep deleted the account, which took its transitions. Any other unreachable one is kept and reported.
3. **Observes** envelopes: a hash under `catalog-documents/`, `catalog-outboards/` or `catalog-indexes/` that no pointer names and no request tracks gets an `envelopes/` request, superseded now, reported as `kept envelope <hash>: observed`. Only a `--delete` run writes that request, so only a `--delete` run starts the envelope's 7 days. A dry run writes nothing: every dry run reports the same envelope `observed` again, and repeated dry runs never count it down.
4. **Deletes** what is due (below), with `--delete`, item by item: subjects (their pointers, then their transitions), then recordings, then envelopes. Just before each item it lists the item's versions, then reads everything again. An item no longer due is kept. One whose requester's catalog moved since the first read is deferred to the next run, which folds the new transitions first. Then:
   - **A push after the drop restarts the grace.** The run lists a recording's blob, manifest and owner record again after the read. If one has a version written after the `requestedAt` of a pending `recordings/` request of the hash, the owner pushed it again (Creator pushes before it publishes, so a publish that failed leaves exactly this). Every such request of the hash moves its `requestedAt` forward to that write's S3 time, never back, and stays pending, so it falls due 7 days after the push (`pushed again recording <hash>`; a dry run reports the same line and writes nothing). Only a publish that lists the hash cancels a drop. An outboard doesn't count: the node writes one itself. The run deletes none of the recording unless another request of the hash still has it due without the moved ones, and then it deletes it as usual, marking every request `deleted`: an operator's (scope `subject` while the catalog block and the suspension stand, and the node refuses a suspended account's push; scope `hash` while the block does, and the node refuses a blocked recording's push), or a `recordings/` request whose drop came after the push, such as one by the account that claimed the recording after `release-owner`. `requestedAt` is on the node's clock and `LastModified` on S3's, so a push within the clock skew of the drop can read as before it, and the drop then stands (clocks: **Running it**, below).
   - **Otherwise it deletes exactly the versions it listed** before the read, so everything it deletes existed when the read judged the item, and a version written after the listing stays. A push that lands after the second listing, during the delete, is in the hour the tombstone's verification covers (step 5), which deletes it again as a write in flight.

   A failed item stays pending for the next run, and the run goes on. A failed listing aborts the run, like any failed read.

   Then it **closes stale requests**. This applies to a recording whose pending requests are kept only for `no owner record` (every other rule passes), when it has no blob, manifest or owner record left, and every outboard version listed is older than `GRACE` (7 days) before the run's start (a delete marker is no object). Either an earlier run deleted it, its owner record last, and failed to write the tombstone, or a push wrote its outboard and then failed to upload the blob, more than `GRACE` ago. The same age holds for every request: a due drop's `requestedAt` is at least that old, and an operator's scope-`subject` request, which has no grace, still keeps a fresh outboard.
   - The run lists the recording's objects and stops there unless that listing alone passes the rule. Otherwise it reads everything again, lists the objects once more, and checks the second listing too.
   - It then deletes exactly the outboard versions it listed first, and **deletes those request records**, writing no tombstone: `closed recording <hash>`, counted as closed, not deleted. A dry run reports `would close recording <hash>` from its first listing and writes nothing.
   - No tombstone means no verification hour (step 5), in which a new push by the requester would read as in flight and be deleted again.
   - An outboard written within `GRACE` of the run's start may be an upload in progress (ingest writes the outboard first), so it keeps the requests (`kept …: no owner record`), and so does any other object. Such a request waits up to `GRACE`: once the outboard is older and no blob, manifest or owner record has arrived, a run closes it, whether the upload failed before or after the drop.
   - **A write during the close keeps the requests**, if it lands before the second listing: a push's blob, manifest or owner record, or a new outboard. The grace restarts only from a push whose owner record names the requester: that makes the request due, and the next run restarts it (the push rule above). Without an owner record, the request stays `kept …: no owner record`. Another account's push is kept as `owner is not the requester`.
   - A crash after a fold wrote a request, and before it deleted the transitions, re-folds them next run and may set a closed request pending again. That run deletes the transitions before it closes the request again, so this converges.
5. **Verifies tombstones.** A deleted item's request stays, marked `deleted` with `deletedAt`, until a run at least an hour later checks its objects. The hour counts from when the tombstone was written, by S3's clock (the request's last-modified time), not from `deletedAt`, which is the run's start on the operator's clock: a long run deletes items well after it starts.
   - an object a new push or publish writes, written more than an hour after the tombstone, is fresh: a recording's blob, manifest or owner record, an envelope's document or index record, a subject's pointer. The tombstone goes, and the objects stay. An outboard never counts: the node writes one itself when it serves a blob or envelope that lacks it;
   - a recording listed again, or an envelope current again: the tombstone goes, the objects stay;
   - with the [account check](#deleted-accounts) on, an envelope whose stored document names another account than the request: `stored by another account <item>`. The tombstone goes, the objects stay, and the next `--delete` run that finds no pointer naming it starts its 7 days;
   - any other object (one written within that hour, by a write in flight during the delete, or an outboard): deleted again (`recreated`), and the tombstone stays. A push after the drop doesn't hold it back here: a write within the hour after the delete was in flight, deleted again when its owner record names the requester or is missing (the sweep deleted that record with the recording). A write under another account's owner record is that account's push: kept (`kept <item>: owner is not the requester`), and so is the tombstone. Here too the run lists the item's versions before its fresh read, and deletes only those; one written after that listing is left for the next run to judge;
   - nothing left: the tombstone goes.

The requests live under `deletion-requests/`, written only by the sweep and `request-deletion`, subjects canonical. Below, *listed* means in the live index of any pointer, whatever its catalog's visibility, except the pointers of an account being deleted (a pending `subjects/` request whose catalog block and suspension stand).

| Request | Body | Due |
|---|---|---|
| `recordings/<sub>/<hash>`: the owner dropped it | `{"hash","subject","requestedAt","seq","state","deletedAt"?}` | 7 days after the drop, while the hash isn't listed or blocked and its owner record names `<sub>`; a push since the drop restarts the 7 days from the push when the sweep takes it (`pushed again`) |
| `operator/<sub>/<hash>`, scope `hash` | `{"hash","subject","requestedAt","reason","scope","state","deletedAt"?}` | while the hash's block stands: at once, listed or not, whoever owns it |
| `operator/<sub>/<hash>`, scope `subject` | as above, and `"accountDeleted"?` | while `<sub>`'s catalog block and suspension stand, the hash isn't listed or blocked, and its owner record names `<sub>` |
| `subjects/<sub>` | `{"subject","requestedAt","reason","state","deletedAt"?,"accountDeleted"?}` | while `<sub>`'s catalog block and suspension stand |
| `envelopes/<hash>`: superseded | `{"hash","owner"?,"supersededAt","source","state","deletedAt"?,"accountDeleted"?}` | 7 days after it was superseded, while no pointer names it (other than an account's being deleted), it isn't blocked, and its owner's catalog isn't hidden (catalog block or `hideCatalog`), unless an operator asked for everything that owner published (`subjects/<owner>`, pending or deleted) and the owner's catalog block and suspension still stand; at once, hidden or not, when the owner's account is [deleted](#deleted-accounts) |

A request with `"accountDeleted": true` is the [account check](#deleted-accounts)'s. It is due while the account reads deleted, instead of while the catalog block and suspension stand, and never otherwise.

`state` is `pending` or `deleted`; `source` is `transition` or `observed`. A recording whose owner record names another account, or that has none, is kept for manual handling, and so is an envelope whose owner is unknown. A recording with no owner record and nothing left but outboard versions older than `GRACE` is closed instead (step 4).

Deleting removes every version and delete marker of the following, as listed before the fresh read that judged the item (a version written after the listing stays), the current one last, so a delete that stops part way never brings an older version back:

- a recording: `blobs/<hash>` first, so nothing is served once anything is gone, then `outboards/<hash>`, `manifests/<hash>` and `moderation/publishers/<hash>`. Ownership ends: the next push claims the recording.
- a subject: each of its pointers, under either key (`catalog-pointers/arkavo:<uuid>`, `catalog-pointers/<uuid>`), then every transition under either key (`catalog-transitions/arkavo:<uuid>/`, `catalog-transitions/<uuid>/`): deleting an account deletes its publish history, which names its recordings and when it dropped them. By then the run has folded every transition a pointer reaches, but those of a chain whose `base` links cycle, which it keeps unfolded; the rest are unreachable. They all go unfolded, and one a publish in flight writes later is deleted by the next run (step 2). Its envelopes are no longer current, so the same run records them, and they are due 7 days later.
- an envelope: `catalog-documents/<hash>`, then `catalog-outboards/<hash>` and `catalog-indexes/<hash>`.

Then the request is marked `deleted`. Suspension, block, catalog-block and audit records are never deleted.

**Output,** on stdout:

- one line per account identity deleted (`account <sub>: deleted (deletedAt <unix seconds>), <n> recordings`, not counted) or has no record of (`kept account <sub>: no account record`), or whose requests were withdrawn (`account <sub>: live, <n> deletion requests withdrawn`);
- one line per transition that lost its publish: `deleted transition <sub>/<name>: lost its publish` (`would delete` in a dry run), not counted;
- one line per due item, in the order taken: `deleted <item>` (`would delete` in a dry run), `kept <item>: <why>`, `pushed again <item>` (a recording pushed again after its drop, whose grace restarts from the push; in a dry run too, writing nothing; counted as kept), `deferred <item>: catalog changed`, `failed <item>: <error>`; then `closed recording <hash>` (`would close` in a dry run), counted as closed, or `failed recording <hash>: <error>`, for each recording whose stale requests were closed: the `kept` line of each request it closed, also before a failure, is left out;
- one per tombstoned item checked: `verified <item>`, `fresh <item>`, `listed again <item>`, `current again <item>`, `stored by another account <item>`, `recreated <item>`, or `kept <item>: <why>` (in a dry run `would verify <item>`, `would forget <item>: <why>`, `would delete again <item>`);
- `kept <request>: <why>` for each pending request not due, and `kept transition <sub>/<name>: <why>` for each transition the fold kept that survives the run: not one the run deleted with its subject (in a dry run, would delete). A subject whose delete failed, at whichever step, lists those that survived it, which the next run's retry deletes;
- `deleted recording <hash> is listed again` or `deleted envelope <hash> is current again` for a deleted item a catalog names again, or `failed final read: <error>` if the read for these lines fails (a failure, counted: every delete is done by then);
- last, the counts: `<n> deleted, <n> closed, <n> kept, <n> deferred, <n> failed` (`would delete` and `would close` in a dry run). A close deletes no recording, so it has a count of its own.

A run that aborts after its first read (a fold write fails, or a re-read or listing before an item or for the tombstones) prints the lines of what it did until then, without counts, then `sweep-deletions aborted: <error>` on stderr.

An `<item>` is `recording <hash>`, `subject <sub>` or `envelope <hash>`; a `<request>` is `recording <sub>/<hash>`, `operator <sub>/<hash>`, `subject <sub>` or `envelope <hash>`. A `<why>` is one of `within grace`, `observed` (an envelope no request tracked, superseded as of this run: step 3), `still listed`, `still current`, `blocked`, `owner is not the requester`, `no owner record`, `block lifted`, `catalog block lifted`, `suspension lifted`, `account not read as deleted` (a marked request of the [account check](#deleted-accounts)), `owner hidden`, `unknown owner`, `no longer due`, `a pointer still names it`, `envelopes pending`, `catalog changed`; a transition's is `younger than grace`, `seq above the current pointer`, `no pointer` or `a cycle in its chain`. It exits 1 if the run aborts, any item failed, the final read failed, or the [account check](#deleted-accounts) withdrew requests or was contradicted (`account <sub>: live, …` or `account <sub>: read as deleted, then not`).

**Running it.**

- **One deletion run at a time, enforced.** `sweep-deletions --delete`, `request-deletion` and `release-owner` each take a lease, the object `deletion-requests/lock`, before they write, and delete it when they finish. While another run holds it, the command exits 1 with `another deletion run holds deletion-requests/lock: <command> by <host> pid <pid>, taken at <unix>, expires at <unix>; try again once it's done`, having written nothing.
  - A lease lasts an hour from its last renewal. A write in its second half renews it first, so a long run keeps it while it keeps writing. A run that dies leaves its lease, and the first command after it expires takes it over (logged as `Taking over an expired deletion lease`).
  - Every write and delete a leased run makes first checks that the lease is still its own and unexpired. A run that went an hour without writing stops before its next write: `the deletion lease expired` or `is no longer this run's`.
  - A dry run takes no lease and can run at any time.
  - An unreadable lock object is refused, not taken over: delete it by hand (every version), once no deletion run is going.
  - The operator credential needs `s3:DeleteObjectVersion` on `deletion-requests/lock`, to release its lease.
  - Only binaries built with the lease take it: don't run an older binary's `--delete`, `request-deletion` or `release-owner` once a scheduled sweep uses it.
- Run `sweep-deletions` and `request-deletion` on a host whose clock is NTP-synced, and keep the node's clock synced too: the hour checks compare S3's write times with the operator host's clock, and the push check (step 4) compares them with a drop's `requestedAt`, which the node's clock set at publish.
- The lease exists because two collisions could lose a request: a tombstone verification that forgets a tombstone (it deletes the record, every version) while `request-deletion` renews that tombstone (`renewed`), which is the renewal that running `--all` again relies on ([Creators who can't publish](#creators-who-cant-publish)); and a close's record delete, or the put that marks a request `deleted`, while `request-deletion` rescopes the same request. If an older binary may have overlapped a sweep, run `request-deletion` again afterwards. It is idempotent: a pending request is left, and a tombstone renewed.
- A full read of the bucket is 14 listings (the envelope objects' 3 prefixes, pointers, index records, transitions, the 4 request prefixes, suspensions, blocks, catalog blocks and owner records; one S3 request per 1,000 keys each) and one GET for each pointer, index record, transition, deletion request, suspension, block, catalog block and owner record. Catalog documents and their outboards are only listed, and no blob, outboard or manifest is read. The GETs run 16 at a time, one prefix after another.
- A `--delete` run reads the bucket in full again before each due item, so with `N` due items and `R` records to GET it makes about `N × R` GETs, 16 at a time. Each due item's own request record (pending, then a tombstone) is among the `R` in every one of those reads, so any `--delete` run with `N` due items makes at least `N²` GETs. `N` is largest in the wave of envelopes superseded before the switch ([Switch day](#switch-day), step 6): the first `--delete` run after the switch only records them, superseded as of that run, and the first run 7 or more days later has them all due at once.
- Counting the read at its start, the one before the tombstones are checked and the one at its end, a `--delete` run makes `N + 3` full reads. It makes one more for each tombstoned item with an object to delete again (step 5), and for each stale request whose recording has no blob, manifest or owner record, and no outboard within `GRACE` (step 4). A dry run makes 2 full reads, at its start and before the tombstones are checked.
- Besides the full reads, a run lists and heads per item. Before each due item's read it lists the item's own versions: a recording's 4 keys, an envelope's 3, a subject's 2 pointer keys and its transitions under both key forms. Only when that read still has a recording due does it list the recording's blob, manifest and owner record again; a dry run lists those of each due recording once. Observing sends one HEAD per observed envelope, for its document's owner, in a dry run too, and every dry run observes the same envelopes again. With the [account check](#deleted-accounts) on, each full read also sends one HEAD, for the document's owner, per deleted envelope that has objects again and per pending envelope of a deleted account. A deleted account's `N` envelopes are due together, and each has its own full read, so they cost `N(N+5)/2` HEADs in a `--delete` run (25 for 5, 250 for 20, 1,950 for 60), one after another. While any catalog is hidden, each other due envelope costs one HEAD too, just before it goes. Checking the tombstones at least an hour old lists each one's keys (a recording's 4, an envelope's 3, a subject's 2 pointer keys), and lists `catalog-pointers/` once when a deleted subject's catalog block and suspension stand. Closing a stale request costs a listing per recording kept for `no owner record`, and a full read and a second listing only when that listing has no blob, manifest or owner record of it, and no outboard within `GRACE`.
- When a run reports `deferred`, run it again promptly: the requester published during the run, and the next run folds that publish first. A deferred item isn't deleted before then, and that wait counts against the 30 days.

#### `request-deletion`

```bash
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml request-deletion \
  --subject <sub> --hash <hash> <hash> --reason "takedown, report 6f9619ff"
tdf-iroh-s3 --config /etc/tdf-iroh-s3/config.toml request-deletion \
  --subject <sub> --all --reason "account closed; the creator can't publish"
```

Exactly one of `--hash` and `--all` (both or neither is a usage error: exit 2). `--reason` is required and stored in each request. It reads the bucket as strictly as the sweep, and checks every precondition before it writes anything:

- **`--hash`:** recordings only. Every hash, 64 lowercase hex characters, must have an active block and must not be a catalog envelope's (one with an object under `catalog-documents/`, `catalog-outboards/` or `catalog-indexes/`): `<hash> is a catalog envelope: --hash deletes recordings only`. It writes `deletion-requests/operator/<sub>/<hash>` with scope `hash` for each, due at once while the block stands. Scope `hash` doesn't check the owner; file it under the recording's owner. To delete a recording that isn't blocked, block it first (`PUT /moderation/blocks/<hash>`).
- **`--all`:** the subject must have an active catalog block and an active suspension (`hideCatalog` or not; checked in that order: `<sub> has no active catalog block: --all needs one`, `<sub> has no active suspension: --all needs one`). A catalog block hides the catalog but doesn't stop publishing: once the sweep has deleted the subject's pointers, the account could publish afresh with `If-None-Match: *`, and the tombstone's verification would forget the request as fresh. A suspended account can't publish while the node gates publishing (`[publishing] required = true`, as in production; with it off, a suspension refuses nothing). It writes a scope-`subject` `operator/<sub>/<hash>` for every hash in the live index of each of the subject's pointers (either key) and every hash whose owner record names the subject, then `deletion-requests/subjects/<sub>`, which deletes the subject's pointers and transitions. That is its whole coverage, and its last line says so. In between it removes the subject's other pending requests of the [account check](#deleted-accounts)'s, which are due only while the account reads deleted; the next `--delete` run finds the envelopes among them superseded anew.

It prints one line per key:

- `requested <key>: <reason>`: a new pending request;
- `exists <key>`: a pending request was already there, and is left as it was;
- `requested <key> (replaces a deleted request): <reason>`: the item was deleted and its tombstone not yet verified; asking again replaces it;
- `requested <key> (replaces a pending scope-subject request): <reason>`, from `--hash`: scope `subject` never deletes a blocked hash, so the request becomes scope `hash`. From `--all`, `(replaces a pending scope-hash request)`: the hash's block was lifted, so scope `hash` would never delete it;
- `requested <key> (replaces the account check's request): <reason>`: the [account check](#deleted-accounts) had asked for it, which is due only while the account reads deleted;
- `withdrawn <key>: the account check's request`, from `--all`: one that nothing here replaces is removed.

`--all` then prints `coverage: live indexes and owner records; add --hash for anything else`. A refusal (an invalid argument, an unreadable record, a catalog envelope's hash, a hash without an active block, a subject without an active catalog block or suspension) comes before any write: it prints the error on stderr, writes nothing, and exits 1. A storage error partway through the writes also exits 1, with the error on stderr, but the requests written before it stay, unprinted, and the next sweep reads them; run the command again, and it reports them as `exists`. Operator requests have no grace: the next `sweep-deletions --delete` deletes them.

### Moderation keeps blocked content

The privacy policy excepts content removed by moderation: a blocked recording or envelope is kept while its block stands. A takedown makes the creator drop the hash (`PUT` refuses a catalog that lists it), and that forced drop is not a request. An owner's earlier drop of a hash blocked since, and a scope-`subject` request, wait while the block stands (`kept …: blocked`). Only `request-deletion --hash` deletes a blocked recording, and only while its block stands. A blocked envelope has no such path: it stays until its block is lifted. A report alone holds nothing back.

### Creators who can't publish

A creator whose entitlement lapsed, who is suspended, or whom the decision service denies can't publish the empty catalog that deletes their recordings. A creator whose catalog is blocked can publish, with `If-None-Match: *` after `GET`'s 404, but the publish drops nothing: `GET` hides the base, and a base it doesn't serve drops nothing ([What a publish records](#what-a-publish-records)). On their request, an operator:

1. **Blocks their catalog and suspends the account,** unless they already are: `PUT /moderation/blocks/catalogs/<sub>` and `PUT /moderation/suspensions/<sub>` ([Moderation](#moderation-operators)). The block hides the catalog at once; the suspension stops the account publishing, so no fresh pointer replaces the ones the sweep deletes. Both are `--all`'s preconditions. Keep both until the sweep is done, envelopes included (step 4): while either is lifted, every request waits (`catalog block lifted`, `suspension lifted`), and an envelope of the subject's that the block or a `hideCatalog` suspension still hides is kept (`owner hidden`). Lifting the suspension afterwards lets the account publish again: a pointer it publishes more than an hour after the deletion is fresh, and the sweep forgets the subject's tombstone.
2. **Runs `request-deletion --subject <sub> --all --reason <why>`.**
3. **Adds what `--all` doesn't delete** with `request-deletion --subject <sub> --hash <hash>...`, blocking each hash first if it isn't: the subject's blocked recordings, which scope `subject` keeps, and anything of theirs outside its coverage, such as a recording no live index lists that has no owner record. Scope `hash` doesn't check the owner, so make sure each hash is the subject's: a recording whose owner record names another account is not theirs to delete.
4. **Runs `sweep-deletions`, then `sweep-deletions --delete`.** That run deletes the subject's pointers, transitions and recordings and records its envelopes, which the first sweep at least 7 days later deletes.

**If the suspension was lifted** before the sweep was done, suspend the account again and run `--all` again. It requests what the account published meanwhile (its new pointers' recordings, and what it pushed, by owner record), and makes the subject's request pending again: it replaces a tombstone still there, and writes a new request where the sweep forgot one as fresh. While the suspension is lifted, a pointer that an in-flight publish landed within the hour after the deletion keeps the subject's tombstone (`kept subject <sub>: suspension lifted`) until the account publishes again, which makes it fresh, or is suspended again, when the next run deletes that pointer again.

### Known gaps

- Without `[deletion] accounts_table`, a deleted account's pointer and empty envelope stay ([Deleted accounts](#deleted-accounts)).
- An empty-catalog publish requests nothing for a creator whose catalog reads 404 (a pointer from before envelopes, a blocked envelope, a catalog block, `hideCatalog`), and Creator skips it on a 404. On request, follow [Creators who can't publish](#creators-who-cant-publish).
- A creator whose catalog `GET` hides, by a catalog block or a block on their current envelope, can publish only from a device whose highest `seq` is above the stored pointer's, until the block is lifted. `GET` answers 404, so Creator signs from the highest `seq` the device has used, 1 on a device that never published. Any other device (a new one, or one that didn't make the latest publish) gets 409 `seq must be greater than <n>`, the stored pointer's, and Creator gives up after one retry. Accepted: a block is an operator's hold. A `hideCatalog` suspension, which hides `GET` too, can't hit this gap: a suspended subject can't publish at all while the node gates publishing (`[publishing] required = true`); with it off, a suspension refuses nothing.
- An account deleted without emptying its catalog keeps owning its recordings until the next sweep erases them ([Deleted accounts](#deleted-accounts)); with the check off, or for a blocked recording, a new account can't push the same files until an operator runs `release-owner` or `request-deletion`.
- Drops before this shipped are not requests: recordings hidden then stay stored, also after their creator deletes their account. On request, use `request-deletion`.
- A creator who hides from a Mac without the recording's archive can undo the Hide only within the 7 days: afterwards re-listing needs a push.
- A publish that lists a hash again between an item's re-check and its delete leaves a listed recording that answers as gone. The sweep reports it: `deleted recording <hash> is listed again`.
- A push that lands while the sweep deletes the recording (after its second listing, before it marks the request deleted) survives that delete, but the tombstone's verification an hour later deletes it again as a write in flight, unless a catalog lists it by then. Push it again after that.
- **A strict read the operator must clear by hand.** The sweep (and `request-deletion`) aborts, writing nothing, when a stored record fails its strict read. Two causes are accepted: a transition under a non-canonical subject such as `arkavo:arkavo:<uuid>` (the IdP doesn't issue these), and a `/2` pointer whose index record is missing (it takes a client resending the same pointer bytes 7 or more days after a failed attempt, landing in the seconds between an envelope's fresh read and its index delete). The error names the key. Remove that pointer or transition, every version, with operator credentials, then run the sweep again. A creator's next publish restores the pointer.
- **Requests reported `kept` on every run,** three kinds, none harmful:
  - `kept recording <hash>: owner is not the requester`: another account pushed the recording within the hour after its delete. The report repeats until that account lists it (the tombstone is then forgotten). To stop it sooner, delete the tombstone record `deletion-requests/recordings/<sub>/<hash>` (or `operator/<sub>/<hash>`), every version.
  - `kept envelope <hash>: unknown owner`: the serving path recreated the envelope's outboard during the delete, and the envelope has no owner on record. Only a hash tree is left, with no titles. To clear it, delete `catalog-outboards/<hash>`, every version; the next run finds nothing and forgets the tombstone.
  - `kept recording <hash>: no owner record`: a blob left by a push in flight, together with a failed tombstone write, so the request stays pending with no owner record to judge it. Either the requester pushes the recording again (its owner record then settles the request), or the operator deletes the recording's `blobs/`, `manifests/` and `outboards/` keys, every version; once the outboard is older than 7 days, a run closes the request.
- A blocked envelope is kept while its block stands: `request-deletion --hash` refuses an envelope's hash, and the sweep holds a blocked envelope (`kept envelope <hash>: blocked`).
- Not deleted at all: recordings pushed but never listed, outside `request-deletion`; leftovers of removed features other than envelopes (`/1` tags, `catalog-index/`, `campaign-creators/`); copies outside the node (what viewers or peers already fetched, the KAS, identity, CloudWatch logs).

### IAM for deletion

- **The instance role** needs `s3:PutObject` and `s3:GetObject` on `<prefix>catalog-transitions/*`: without `s3:PutObject` every publish answers 502 `storage unavailable`, and without `s3:GetObject` so does every resend of a publish whose transition is already stored. Its conditional creates on `moderation/publishers/*` are under [IAM](#iam).
- **Operators** running any of the four commands need `s3:ListBucket`, `s3:ListBucketVersions`, `s3:GetObject`, `s3:PutObject` and `s3:DeleteObjectVersion` on the bucket, under the prefix. They delete only with a `VersionId` (every version, delete markers included), so `s3:DeleteObject` isn't needed.
- **Whoever runs `sweep-deletions` with `[deletion] accounts_table`** needs `dynamodb:GetItem` on that table and nothing else on it. Limit it to what the command reads (`dynamodb:Attributes` = `user_id`, `deleted_at`; `dynamodb:Select` = `SPECIFIC_ATTRIBUTES`): the rest of a row is the person's.

### Old versions

The sweep deletes every version of what it deletes. An overwrite keeps the old version, though: a pointer's, a manifest's, a request record's. There is no bucket-wide lifecycle rule for them, by decision: only the 1-day rule on `moderation/sessions/` ([Publishing](#1-open-a-publish-session-for-the-iroh-endpoint-that-will-push)) is set. A deleted account's old pointer versions go with the account ([Deleted accounts](#deleted-accounts)).

### Switch day

Ownership, pointer `/2` and deletion ship as three PRs that merge and deploy together: a deploy of ownership alone would refuse every publish until `claim-owners --write` had run. In order:

1. **ArkavoKit release:** reads pointer `/1` and `/2`, writes `/2`. Its `CatalogPublishRequest` refuses a `/2` whose `indexHash` doesn't match its catalog.
2. **A viewer build that accepts `/2`** reaches users, or a patch to the viewer's own pointer parser.
3. **Before the deploy,** with operator credentials and the new binary:
   1. Against a scratch versioned bucket, never production: `TDF_IROH_S3_VERSIONED_BUCKET=<scratch bucket> AWS_REGION=<region> cargo test --test s3_versioned_test -- --ignored --nocapture` passes. With either variable unset, every test passes without touching S3 and prints `<test> skipped: set TDF_IROH_S3_VERSIONED_BUCKET and AWS_REGION` (shown only with `--nocapture`). A run that prints it proves nothing.
   2. `claim-owners` reports no conflicts; then `claim-owners --write`.
   3. `sweep-deletions` (a dry run) on production completes: no unreadable record. Time it: a `--delete` run costs about one full read per due item, and a dry run about two full reads. It reports each envelope superseded before the switch as `kept envelope <hash>: observed`, and keeps doing so on every dry run: their 7 days start only at the first `--delete` run (step 6).
   4. The instance role has `s3:PutObject` and `s3:GetObject` on `catalog-transitions/*` ([IAM for deletion](#iam-for-deletion)).
4. **Deploy the node with no overlap:** no instance running the old code serves after a new one does. An old instance would overwrite owner records and accept `/1` publishes that write no transition, which breaks the chain the sweep follows. Then run `claim-owners` (a dry run) again. From here `/1` publishes get 422 `invalid bundle: pointer schema must be "arkavo.catalog-pointer/2"`, so Creator rc.2 and earlier TestFlight builds can't publish, update or hide.
5. **The Creator release that publishes `/2` ships.** Before the switch, test it against a node running this version outside production.
6. **The operator schedules `sweep-deletions --delete` daily** from then on, for example in the deploy runbook: nothing in the node runs it. The first `--delete` run after the switch records every envelope superseded before it, each carrying its entries' metadata TDFs, titles included (no transition named them, so the run observes them), and their 7 days start then: the dry runs before it start nothing. The first run 7 or more days later deletes them all in one wave.

## Configuration

```toml
[publishing]
required = true                    # false: open pushes and tag writes (development only)
entitlement = "https://patreon.arkavo.com/attr/arkavo-creator/value/publish"
audience = "arkavo"                # "" disables the audience check
session_ttl_secs = 900
operator_client_ids = ["moderation"]
moderation_refresh_secs = 30
decisions = "local"                # local | shadow | pdp (needs [catalog.authz] endpoint)
catalog_decisions = "local"        # who decides a catalog's attribute (opentdf-platform#78): local | shadow | pdp (needs [catalog.authz])
catalog_action = "publish"         # the action catalog_decisions asks the platform for
```

`catalog_decisions` is apart from `decisions`. In `pdp` the platform decides `publish` on the envelope's attribute for every catalog publish, under its own rules (opentdf-platform#78 and later: a creator's own campaign, `creator` and `purchase` values). The node checks only the attribute's shape, and never compares it with the previous catalog's, so a creator may move a catalog to another attribute in one publish. A catalog publish the platform doesn't grant is refused, campaign catalogs included, so check the live creators' grants with the platform before switching. Run `shadow` first: it enforces the node's rule and logs `Catalog publish shadow`, with the catalog hash, its attribute and both answers, and `Publish decision shadow: agrees` / `disagrees` (`on="catalog"`), for each publish. See [creator-catalogs.md](creator-catalogs.md#the-envelope).

The node's IAM role needs `s3:PutObject`, `s3:GetObject` and `s3:ListBucket` on `<prefix>moderation/*`, which includes `moderation/audit/` and the conditional creates of `moderation/publishers/` (see [IAM](#iam)), and `s3:PutObject` and `s3:GetObject` on `<prefix>catalog-transitions/*` (see [IAM for deletion](#iam-for-deletion)).
