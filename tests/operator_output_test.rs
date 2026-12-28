//! The operator commands print their report on stdout and nothing else, so
//! it can be piped or saved: their logs go to stderr, and `aws_config`'s
//! credential lines, which print the access key ID, stay out unless
//! `RUST_LOG` asks for them.

use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

const ACCESS_KEY_ID: &str = "AKIDOPERATOROUTPUTTEST";
const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A loopback S3 holding no object: every GET is 404 `NoSuchKey`, a
/// version listing is empty, and a PUT (the deletion lease) is taken as
/// version `v1` and kept nowhere.
async fn empty_s3() -> String {
    let app = axum::Router::new().fallback(
        |method: axum::http::Method, uri: axum::http::Uri| async move {
            if method == axum::http::Method::PUT {
                return (StatusCode::OK, [("x-amz-version-id", "v1")], "").into_response();
            }
            if uri.query().is_some_and(|q| q.contains("versions")) {
                return (
                    StatusCode::OK,
                    "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>",
                )
                    .into_response();
            }
            (
                StatusCode::NOT_FOUND,
                "<Error><Code>NoSuchKey</Code><Message>none</Message></Error>",
            )
                .into_response()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    url
}

/// `release-owner` of a hash with no owner record, against [`empty_s3`],
/// with the credentials in a profile file (the provider that logs them),
/// `RUST_LOG` as given. Its exit status, stdout and stderr.
async fn release_owner(rust_log: Option<&str>) -> (bool, String, String) {
    let endpoint = empty_s3().await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[s3]\nbucket = \"b\"\nregion = \"us-east-1\"\n\
             endpoint_url = \"{endpoint}\"\nforce_path_style = true\n"
        ),
    )
    .unwrap();
    std::fs::write(dir.path().join("config"), "").unwrap();
    let credentials = dir.path().join("credentials");
    std::fs::write(
        &credentials,
        format!("[default]\naws_access_key_id = {ACCESS_KEY_ID}\naws_secret_access_key = x\n"),
    )
    .unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_tdf-iroh-s3"));
    command
        .env_clear()
        .env("HOME", dir.path())
        .env("AWS_CONFIG_FILE", dir.path().join("config"))
        .env("AWS_SHARED_CREDENTIALS_FILE", &credentials)
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .arg("--config")
        .arg(&config)
        .args([
            "release-owner",
            "--hash",
            HASH,
            "--subject",
            "u1",
            "--reason",
            "test",
        ]);
    if let Some(filter) = rust_log {
        command.env("RUST_LOG", filter);
    }
    let out = command.output().await.unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_commands_stdout_is_only_its_report() {
    let (ok, stdout, stderr) = release_owner(None).await;
    assert!(!ok, "nothing to release: exit 1");
    assert_eq!(
        stdout,
        format!("not released: {HASH} has no owner record\n"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("Config loaded"), "logs on stderr: {stderr}");
    assert!(
        !stderr.contains(ACCESS_KEY_ID),
        "no credential lines: {stderr}"
    );
}

/// `RUST_LOG` still decides, and asking for `aws_config` shows its lines,
/// on stderr too.
#[tokio::test(flavor = "multi_thread")]
async fn rust_log_still_decides_what_an_operator_command_logs() {
    let (_, stdout, stderr) = release_owner(Some("info")).await;
    assert_eq!(
        stdout,
        format!("not released: {HASH} has no owner record\n")
    );
    assert!(stderr.contains(ACCESS_KEY_ID), "{stderr}");
}

const ACCOUNT: &str = "550e8400-e29b-41d4-a716-446655440000";

/// What [`one_deleted_owner`] holds and was asked.
#[derive(Default)]
struct Cloud {
    /// S3's objects, one version each.
    objects: BTreeMap<String, Vec<u8>>,
    /// Every request that changed S3.
    writes: Vec<String>,
    /// The tables looked up.
    tables: BTreeSet<String>,
    lookups: usize,
}

/// A loopback stand-in for S3 and DynamoDB at once. S3 holds one recording,
/// `HASH`, and its owner record, [`ACCOUNT`]'s; every table says [`ACCOUNT`]
/// is deleted, but `unsure` only once.
async fn one_deleted_owner() -> (String, Arc<Mutex<Cloud>>) {
    let owner = serde_json::json!({"hash": HASH, "subject": ACCOUNT, "endpointId": "e", "at": 1});
    let cloud = Arc::new(Mutex::new(Cloud {
        objects: BTreeMap::from([
            (format!("blobs/{HASH}"), b"blob".to_vec()),
            (
                format!("moderation/publishers/{HASH}"),
                owner.to_string().into_bytes(),
            ),
        ]),
        ..Cloud::default()
    }));
    let state = cloud.clone();
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: axum::body::Bytes| async move {
            let mut cloud = state.lock().unwrap();
            if let Some(target) = headers.get("x-amz-target") {
                assert_eq!(target, "DynamoDB_20120810.GetItem");
                let asked: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let table = asked["TableName"].as_str().unwrap().to_string();
                cloud.lookups += 1;
                let mut row = serde_json::json!({"user_id": {"S": ACCOUNT}});
                if table != "unsure" || cloud.lookups == 1 {
                    row["deleted_at"] = serde_json::json!({"N": "1791200000"});
                }
                cloud.tables.insert(table);
                return axum::Json(serde_json::json!({"Item": row})).into_response();
            }
            let key = uri.path().trim_start_matches('/');
            let key = key.strip_prefix("b/").unwrap_or("");
            let query = uri.query().unwrap_or_default();
            if method == Method::PUT || method == Method::DELETE {
                cloud.writes.push(format!("{method} {key}"));
                if method == Method::PUT {
                    cloud.objects.insert(key.to_string(), body.to_vec());
                } else {
                    cloud.objects.remove(key);
                }
                return (StatusCode::OK, [("x-amz-version-id", "v1")], "").into_response();
            }
            if key.is_empty() {
                let prefix = query
                    .split('&')
                    .find_map(|q| q.strip_prefix("prefix="))
                    .unwrap_or_default()
                    .replace("%2F", "/");
                let keys = cloud.objects.keys().filter(|k| k.starts_with(&prefix));
                let of = |tag: &str, id: &str| -> String {
                    keys.clone()
                        .map(|k| {
                            format!(
                                "<{tag}><Key>{k}</Key>{id}<IsLatest>true</IsLatest>\
                                 <LastModified>2026-01-01T00:00:00.000Z</LastModified>\
                                 <Size>1</Size></{tag}>"
                            )
                        })
                        .collect()
                };
                return if query.contains("versions") {
                    let listed = of("Version", "<VersionId>v1</VersionId>");
                    format!("<ListVersionsResult><IsTruncated>false</IsTruncated>{listed}</ListVersionsResult>")
                } else {
                    let listed = of("Contents", "");
                    format!("<ListBucketResult><IsTruncated>false</IsTruncated>{listed}</ListBucketResult>")
                }
                .into_response();
            }
            match cloud.objects.get(key) {
                Some(body) => {
                    ([("x-amz-version-id", "v1"), ("etag", "\"e\"")], body.clone()).into_response()
                }
                None => (
                    StatusCode::NOT_FOUND,
                    "<Error><Code>NoSuchKey</Code><Message>none</Message></Error>",
                )
                    .into_response(),
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.ok() });
    (url, cloud)
}

/// `sweep-deletions` with `deletion` ending its config file and `args`
/// after it, against [`one_deleted_owner`]. Its exit status, stdout, stderr
/// and what S3 and DynamoDB saw.
async fn sweep_deletions(deletion: &str, args: &[&str]) -> (bool, String, String, Cloud) {
    command(deletion, &[&["sweep-deletions"], args].concat(), &[]).await
}

/// Any command so, with `objects` in S3 too.
async fn command(
    deletion: &str,
    args: &[&str],
    objects: &[(String, serde_json::Value)],
) -> (bool, String, String, Cloud) {
    let (endpoint, cloud) = one_deleted_owner().await;
    for (key, body) in objects {
        let body = body.to_string().into_bytes();
        cloud.lock().unwrap().objects.insert(key.clone(), body);
    }
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[s3]\nbucket = \"b\"\nregion = \"us-east-1\"\n\
             endpoint_url = \"{endpoint}\"\nforce_path_style = true\n{deletion}"
        ),
    )
    .unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_tdf-iroh-s3"))
        .env_clear()
        .env("HOME", dir.path())
        .env("AWS_ACCESS_KEY_ID", ACCESS_KEY_ID)
        .env("AWS_SECRET_ACCESS_KEY", "x")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_ENDPOINT_URL_DYNAMODB", &endpoint)
        .arg("--config")
        .arg(&config)
        .args(args)
        .output()
        .await
        .unwrap();
    let cloud = std::mem::take(&mut *cloud.lock().unwrap());
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        cloud,
    )
}

/// The command as the job runs it. Without `--delete` it reports a deleted
/// account's recording and writes nothing at all; with it, the recording
/// goes. Either way it asks the configured table.
#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_erases_a_deleted_accounts_recording() {
    let table = "[deletion]\naccounts_table = \"t\"\n";
    let account = format!("account {ACCOUNT}: deleted (deletedAt 1791200000), 1 recordings\n");
    for (args, verb) in [(&[][..], "would delete"), (&["--delete"], "deleted")] {
        let (ok, stdout, stderr, cloud) = sweep_deletions(table, args).await;
        assert!(ok, "{stdout}{stderr}");
        assert!(stdout.starts_with(&account), "{stdout}");
        let line = format!("{verb} recording {HASH}\n");
        assert!(stdout.contains(&line), "{stdout}");
        assert_eq!(cloud.tables, BTreeSet::from(["t".to_string()]));
        let stored = cloud.objects.keys().filter(|k| k.contains(HASH));
        let stored: Vec<_> = stored
            .filter(|k| !k.starts_with("deletion-requests/"))
            .collect();
        if args.is_empty() {
            assert_eq!(cloud.writes, Vec::<String>::new());
            assert_eq!(stored.len(), 2);
        } else {
            assert_eq!(stored, Vec::<&String>::new(), "{stdout}");
        }
    }
}

/// A table that says deleted, then live, fails the command, though the run
/// finishes, a dry run too: the job's alarm is for a failed run.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_that_contradicts_itself_fails_the_command() {
    let table = "[deletion]\naccounts_table = \"unsure\"\n";
    for args in [&[][..], &["--delete"]] {
        let (ok, stdout, stderr, cloud) = sweep_deletions(table, args).await;
        assert!(!ok, "{args:?}: {stdout}{stderr}");
        assert!(stdout.contains(" 0 failed\n"), "it finished: {stdout}");
        assert!(cloud.objects.contains_key(&format!("blobs/{HASH}")));
    }
}

/// Without the section the check is off, and the report says so, wherever
/// else the table's name was put; a misspelt section, or a blank table,
/// stops the command before it reads or writes the bucket.
#[tokio::test(flavor = "multi_thread")]
async fn a_misplaced_account_check_is_reported_or_stops_the_sweep() {
    for off in [
        "",
        "accounts_table = \"t\"\n",
        "[s3.deletion]\naccounts_table = \"t\"\n",
        "[publishing]\naccounts_table = \"t\"\n",
    ] {
        let (ok, stdout, stderr, cloud) = sweep_deletions(off, &[]).await;
        assert!(ok && !stdout.contains(ACCOUNT), "{off}: {stdout}{stderr}");
        let line = "accounts not looked up: no [deletion] accounts_table\n";
        assert!(stdout.starts_with(line), "{off}: {stdout}");
        assert!(cloud.tables.is_empty(), "{off}");
    }
    for wrong in [
        "[deletions]\naccounts_table = \"t\"\n",
        "[deletion]\naccounts_table = \"\"\n",
    ] {
        let (ok, stdout, _, cloud) = sweep_deletions(wrong, &["--delete"]).await;
        assert!(!ok && stdout.is_empty(), "{wrong}: {stdout}");
        assert_eq!(cloud.writes, Vec::<String>::new(), "{wrong}");
    }
}

/// `request-deletion --all` says of each request what became of it: one of
/// the account check's that no operator's replaces is withdrawn.
#[tokio::test(flavor = "multi_thread")]
async fn request_deletion_reports_a_withdrawn_request() {
    let envelope = "e".repeat(64);
    let withdrawn = format!("deletion-requests/envelopes/{envelope}");
    let objects = [
        (
            format!("moderation/catalog-blocks/{ACCOUNT}"),
            serde_json::json!({"subject": ACCOUNT, "reason": "r", "by": "op", "at": 1}),
        ),
        (
            format!("moderation/suspensions/{ACCOUNT}"),
            serde_json::json!({"subject": ACCOUNT, "reason": "r", "hideCatalog": false,
                               "by": "op", "at": 1}),
        ),
        (
            withdrawn.clone(),
            serde_json::json!({"hash": envelope, "owner": ACCOUNT, "supersededAt": 1,
                               "source": "observed", "state": "pending", "accountDeleted": true}),
        ),
    ];
    let args = [
        "request-deletion",
        "--subject",
        ACCOUNT,
        "--all",
        "--reason",
        "gone",
    ];
    let (ok, stdout, stderr, cloud) = command("", &args, &objects).await;
    assert!(ok, "{stdout}{stderr}");
    assert_eq!(
        stdout,
        format!(
            "requested deletion-requests/operator/{ACCOUNT}/{HASH}: gone\n\
             withdrawn {withdrawn}: the account check's request\n\
             requested deletion-requests/subjects/{ACCOUNT}: gone\n\
             coverage: live indexes and owner records; add --hash for anything else\n"
        )
    );
    assert!(!cloud.objects.contains_key(&withdrawn));
}
