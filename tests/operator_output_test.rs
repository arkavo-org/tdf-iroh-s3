//! The operator commands print their report on stdout and nothing else, so
//! it can be piped or saved: their logs go to stderr, and `aws_config`'s
//! credential lines, which print the access key ID, stay out unless
//! `RUST_LOG` asks for them.

use axum::http::StatusCode;
use axum::response::IntoResponse;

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

/// A loopback stand-in for S3 and DynamoDB at once. S3 holds one owner
/// record, `HASH`'s by [`ACCOUNT`]; the account table says [`ACCOUNT`] is
/// deleted. Every request that isn't a read is written down.
async fn one_deleted_owner() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = writes.clone();
    let app = axum::Router::new().fallback(
        move |method: axum::http::Method,
              uri: axum::http::Uri,
              headers: axum::http::HeaderMap| async move {
            let query = uri.query().unwrap_or_default().to_string();
            let key = format!("moderation/publishers/{HASH}");
            if let Some(target) = headers.get("x-amz-target") {
                assert_eq!(target, "DynamoDB_20120810.GetItem");
                return axum::Json(serde_json::json!({"Item": {
                    "user_id": {"S": ACCOUNT}, "deleted_at": {"N": "1791200000"}}}))
                .into_response();
            }
            if method != axum::http::Method::GET && method != axum::http::Method::HEAD {
                seen.lock().unwrap().push(format!("{method} {uri}"));
                return (StatusCode::OK, [("x-amz-version-id", "v1")], "").into_response();
            }
            if query.contains("versions") {
                return "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"
                    .into_response();
            }
            if query.contains("list-type=2") {
                let listed = if query.contains("prefix=moderation%2Fpublishers%2F") {
                    format!(
                        "<Contents><Key>{key}</Key>\
                         <LastModified>2026-01-01T00:00:00.000Z</LastModified>\
                         <Size>1</Size></Contents>"
                    )
                } else {
                    String::new()
                };
                return format!(
                    "<ListBucketResult><IsTruncated>false</IsTruncated>{listed}</ListBucketResult>"
                )
                .into_response();
            }
            if uri.path().ends_with(&key) {
                return serde_json::json!({"hash": HASH, "subject": ACCOUNT, "endpointId": "e", "at": 1})
                    .to_string()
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
    (url, writes)
}

/// `sweep-deletions` with `deletion` ending its config file and `args`
/// after it, against [`one_deleted_owner`]. Its exit status, stdout, stderr
/// and what it wrote.
async fn sweep_deletions(deletion: &str, args: &[&str]) -> (bool, String, String, Vec<String>) {
    let (endpoint, writes) = one_deleted_owner().await;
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
        .arg("sweep-deletions")
        .args(args)
        .output()
        .await
        .unwrap();
    let writes = writes.lock().unwrap().clone();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        writes,
    )
}

/// The command as the job runs it: without `--delete` it reports a deleted
/// account's recording and writes nothing at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_of_the_sweep_writes_nothing() {
    let table = "[deletion]\naccounts_table = \"t\"\n";
    let (ok, stdout, stderr, writes) = sweep_deletions(table, &[]).await;
    assert!(ok, "{stdout}{stderr}");
    let account = format!("account {ACCOUNT}: deleted (deletedAt 1791200000), 1 recordings\n");
    assert!(stdout.starts_with(&account), "{stdout}");
    assert!(
        stdout.contains(&format!("would delete recording {HASH}\n")),
        "{stdout}"
    );
    assert_eq!(writes, Vec::<String>::new());

    // The stand-in does see a run that writes.
    let (_, _, _, writes) = sweep_deletions(table, &["--delete"]).await;
    assert!(!writes.is_empty());
}

/// Without the section the check is off; a misspelt one, or a blank table,
/// stops the command before it reads or writes the bucket.
#[tokio::test(flavor = "multi_thread")]
async fn a_misspelt_account_check_stops_the_sweep() {
    let (ok, stdout, stderr, _) = sweep_deletions("", &[]).await;
    assert!(ok && !stdout.contains(ACCOUNT), "{stdout}{stderr}");
    assert!(stderr.contains("aren't looked up"), "{stderr}");
    for wrong in [
        "[deletions]\naccounts_table = \"t\"\n",
        "[deletion]\naccounts_table = \"\"\n",
    ] {
        let (ok, stdout, _, writes) = sweep_deletions(wrong, &["--delete"]).await;
        assert!(!ok && stdout.is_empty(), "{wrong}: {stdout}");
        assert_eq!(writes, Vec::<String>::new(), "{wrong}");
    }
}
