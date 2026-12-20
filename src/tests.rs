use super::*;
use prokrust_connector_sdk::conformance::scan_single_file;
use serde_json::Value;
use std::{fs, os::unix::fs::symlink, path::Path, sync::Arc};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

const ACCOUNT: &str = "exampleretail.dfs.core.windows.net";
const LOGIN: &str = "login.microsoftonline.com";
const CLIENT: &str = "22222222-2222-4222-8222-222222222222";
const TENANT: &str = "11111111-1111-4111-8111-111111111111";
const PATH: &str = "retail/year=2026/invoices.csv";
const CSV: &[u8] = b"id,amount\n42,4.5\n";

fn example(federated: bool) -> Value {
    let source = if federated {
        include_str!("../examples/retail-federation.json")
    } else {
        include_str!("../examples/retail-client-secret.json")
    };
    serde_json::from_str::<Value>(source).unwrap()["spec"].take()
}
fn policy(spec: &Value) -> auth::Policy {
    serde_json::from_value(json!({"bindings":[{"workspace":"analytics","spec":spec}],"audience":"api://AzureADTokenExchange"})).unwrap()
}
fn config(federated: bool) -> auth::Config {
    let mut cfg = example(federated);
    cfg["files"] = json!([PATH]);
    serde_json::from_value(cfg).unwrap()
}
fn selector(path: &str) -> Selector {
    make_selector("v1", &json!({"path":path})).unwrap()
}

#[test]
fn installer_binding_covers_the_exact_workspace_endpoint_identity_and_paths() {
    for federated in [true, false] {
        let mut spec = example(federated);
        let approved = policy(&spec);
        let cfg = serde_json::from_value(spec.clone()).unwrap();
        approved.admit("analytics", &cfg).unwrap();
        assert!(approved.admit("elsewhere", &cfg).is_err());
        for (field, value) in [
            ("tenantId", json!(CLIENT)),
            ("clientId", json!(TENANT)),
            ("fileSystem", json!("other")),
            ("accountName", json!("elsewhere")),
            ("files", json!(["other.csv"])),
        ] {
            let mut changed = spec.clone();
            changed[field] = value;
            assert!(
                approved
                    .admit("analytics", &serde_json::from_value(changed).unwrap())
                    .is_err()
            );
        }
        spec["authMode"] = if federated {
            json!("clientSecret")
        } else {
            json!("federation")
        };
        assert!(
            policy(&spec)
                .admit("analytics", &serde_json::from_value(spec).unwrap())
                .is_err()
        );
    }
    for (field, value) in [
        ("tenantId", json!("common")),
        ("clientId", json!("not-an-id")),
        ("accountName", json!("a.dfs.core.windows.net")),
        ("accountName", json!("a/b")),
        ("fileSystem", json!("a--b")),
        ("fileSystem", json!("x")),
        ("credentialsSecretRef", json!({"name":"connector-admin"})),
        ("files", json!(["a.csv", "a.csv"])),
    ] {
        let mut bad = example(false);
        bad[field] = value;
        assert!(
            policy(&bad)
                .admit("analytics", &serde_json::from_value(bad).unwrap())
                .is_err()
        );
    }
}

#[test]
fn valid_paths_are_exact_references_without_uri_fragments() {
    let schemas = Adls::schemas().unwrap();
    let files = example(true)["files"].clone();
    for file in files.as_array().unwrap() {
        schemas.validate(&selector(file.as_str().unwrap())).unwrap();
    }
    let source = Adls::new(config(true), PathBuf::new()).unwrap();
    assert!(source.select(&selector("other.csv")).is_err());
    assert_eq!(source.select(&selector(PATH)).unwrap(), PATH);
    assert_eq!(
        source.locator(PATH),
        format!("https://{ACCOUNT}/datasets/{PATH}")
    );
    for bad in [
        "../a.csv",
        "a/./b.csv",
        "a/../b.csv",
        "a//b.csv",
        "a\\b.csv",
        "a.csv?sas=f.csv",
        "x%2fb.csv",
        "a.csv#b.csv",
        "/root.csv",
        "blob.zip",
        "a.csv.gz",
        "abfs://a/b.csv",
        "a\nb.csv",
    ] {
        assert!(schemas.validate(&selector(bad)).is_err());
        let mut spec = example(true);
        spec["files"] = json!([bad]);
        assert!(
            policy(&spec)
                .admit("analytics", &serde_json::from_value(spec).unwrap())
                .is_err()
        );
    }
}

#[test]
fn pin_rejects_weak_or_ambiguous_etags_directories_and_partial_replies() {
    assert_eq!(etag("0xABCD").unwrap(), "\"0xABCD\"");
    for tag in [
        "",
        "abc",
        "W/\"weak\"",
        "*",
        "\"*\"",
        "\"a\",\"b\"",
        "\"bad\r\n\"",
        "0x",
    ] {
        assert!(etag(tag).is_err());
    }
    for (status, kind, encoding) in [
        (200, "directory", "identity"),
        (206, "file", "identity"),
        (200, "file", "gzip"),
    ] {
        let response = http::Response::builder()
            .status(status)
            .header("x-ms-resource-type", kind)
            .header("Content-Length", "10")
            .header("ETag", "\"v1\"")
            .header("Content-Encoding", encoding)
            .body(Bytes::new())
            .unwrap()
            .into();
        assert!(Pin::decode(&response, true).is_err());
    }
    let source = Adls::new(config(true), PathBuf::new()).unwrap();
    let mut view = SourceView {
        source_identity: source.locator(PATH),
        consistency: Consistency::AtomicSourceSnapshot.into(),
        snapshot_descriptor: Pin {
            version: 1,
            bytes: 100,
            etag: "\"v1\"".into(),
        }
        .descriptor()
        .unwrap(),
        ..Default::default()
    };
    assert!(source.restore(PATH, &view).is_ok());
    assert!(source.restore("sibling.csv", &view).is_err());
    view.snapshot_descriptor = Pin {
        version: 1,
        bytes: 100,
        etag: "*".into(),
    }
    .descriptor()
    .unwrap();
    assert!(source.restore(PATH, &view).is_err());
}

fn project(root: &Path, generation: &str) {
    let path = root.join(generation);
    fs::create_dir(&path).unwrap();
    for (name, value) in [
        ("accountName", "exampleretail"),
        ("fileSystem", "datasets"),
        ("clientId", CLIENT),
        ("tenantId", TENANT),
        ("clientSecret", "opaque+secret&value"),
        ("token", "abc.def.ghi"),
    ] {
        fs::write(path.join(name), value).unwrap();
    }
    let next = root.join("next");
    symlink(generation, &next).unwrap();
    fs::rename(next, root.join("..data")).unwrap();
}

#[tokio::test]
async fn projected_secret_is_scoped_to_an_account_and_application() {
    let root = tempfile::tempdir().unwrap();
    project(root.path(), "a");
    let path = root.path().join("a");
    assert!(auth::credential(&config(false), &path).await.is_ok());
    fs::write(path.join("clientId"), TENANT).unwrap();
    assert!(auth::credential(&config(false), &path).await.is_err());
    fs::write(path.join("token"), "no-jwt").unwrap();
    assert!(auth::credential(&config(true), &path).await.is_err());
}

#[derive(Copy, Clone)]
enum Reply {
    Token,
    Head,
    File,
    Rotate,
    Changed,
    TooBig,
    Error(u16),
    WrongSize,
}

async fn exercise(federation: bool, replies: &[Reply]) -> Result<Bytes> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec![LOGIN.into(), ACCOUNT.into()]).unwrap();
    let server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    project(dir.path(), "initial");
    let mut source = Adls::new(config(federation), dir.path().to_path_buf()).unwrap();
    source.client = Client::builder()
        .no_proxy()
        .resolve(LOGIN, addr)
        .resolve(ACCOUNT, addr)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .add_root_certificate(reqwest::Certificate::from_der(cert.cert.der()).unwrap())
        .build()
        .unwrap();
    let serve = async {
        let mut generation = 1;
        for reply in replies {
            let (socket, _) = socket.accept().await.unwrap();
            let mut stream = BufReader::new(acceptor.accept(socket).await.unwrap());
            let mut first = String::new();
            stream.read_line(&mut first).await.unwrap();
            let mut headers = std::collections::HashMap::new();
            loop {
                let mut line = String::new();
                assert!(stream.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.split_once(':').unwrap();
                headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
            }
            let mut etag = "\"0xABC\"";
            let mut status = 200;
            let mut length = CSV.len();
            let mut body = Vec::new();
            if matches!(reply, Reply::Token) {
                assert_eq!(headers["host"], LOGIN);
                assert!(!headers.contains_key("authorization"));
                assert_eq!(
                    first,
                    format!("POST /{TENANT}/oauth2/v2.0/token HTTP/1.1\r\n")
                );
                let mut request = vec![0u8; headers["content-length"].parse().unwrap()];
                stream.read_exact(&mut request).await.unwrap();
                let request = String::from_utf8(request).unwrap();
                assert!(request.contains("grant_type=client_credentials"));
                assert!(request.contains("scope=https%3A%2F%2Fstorage.azure.com%2F.default"));
                assert!(request.contains(&format!("client_id={CLIENT}")));
                if federation {
                    assert!(request.contains("client_assertion=abc.def.ghi"));
                    assert!(request.contains("client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"));
                    assert!(!request.contains("client_secret"));
                } else {
                    assert!(request.contains("client_secret=opaque%2Bsecret%26value"));
                    assert!(!request.contains("client_assertion"));
                }
                body=json!({"token_type":"Bearer","expires_in":3600,"access_token":format!("storage-{generation}")}).to_string().into_bytes();
                length = body.len();
            } else {
                assert_eq!(headers["host"], ACCOUNT);
                assert_eq!(
                    headers["authorization"],
                    format!("Bearer storage-{generation}")
                );
                assert_eq!(headers["x-ms-version"], "2023-11-03");
                assert_eq!(headers["accept-encoding"], "identity");
                if matches!(reply, Reply::Head | Reply::Rotate | Reply::TooBig) {
                    assert_eq!(first, format!("HEAD /datasets/{PATH} HTTP/1.1\r\n"));
                    assert!(!headers.contains_key("if-match"));
                    if matches!(reply, Reply::Rotate) {
                        generation += 1;
                        project(dir.path(), "second");
                    }
                    if matches!(reply, Reply::TooBig) {
                        length = 1025;
                    }
                } else {
                    assert_eq!(first, format!("GET /datasets/{PATH} HTTP/1.1\r\n"));
                    assert_eq!(headers["if-match"], "\"0xABC\"");
                    body = CSV.to_vec();
                    match reply {
                        Reply::Error(code) => {
                            status = *code;
                            body = b"sensitive-vendor-error".to_vec();
                            length = body.len();
                        }
                        Reply::Changed => etag = "\"0xDEF\"",
                        Reply::WrongSize => length += 1,
                        _ => {}
                    }
                }
            }
            let head = format!(
                "HTTP/1.1 {status} Response\r\nConnection: close\r\nETag: {etag}\r\nx-ms-resource-type: file\r\nContent-Length: {length}\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            let _ = stream.shutdown().await;
        }
    };
    let scan = scan_single_file(source, Adls::schemas().unwrap(), selector(PATH));
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(serve, scan).1
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn sdk_stages_exact_bytes_with_federation_retry_and_client_secret_rotation() {
    use Reply::*;
    assert_eq!(
        exercise(true, &[Token, Head, Error(503), File])
            .await
            .unwrap(),
        CSV
    );
    assert_eq!(
        exercise(false, &[Token, Rotate, Token, File])
            .await
            .unwrap(),
        CSV
    );
}

#[tokio::test]
async fn sdk_fails_closed_on_bad_credentials_changes_redirects_and_budget_overruns() {
    use Reply::*;
    for (last, reason) in [
        (Changed, "SOURCE_CHANGED"),
        (WrongSize, "SOURCE_CHANGED"),
        (Error(412), "SOURCE_CHANGED"),
        (Error(404), "SOURCE_CHANGED"),
        (Error(403), "AUTHORIZATION_MISMATCH"),
        (Error(401), "AUTHORIZATION_MISMATCH"),
        (Error(307), "SOURCE_REQUEST_REJECTED"),
    ] {
        let failure = exercise(true, &[Token, Head, last]).await.unwrap_err();
        assert_eq!(failure.reason(), reason);
        assert!(!failure.to_string().contains("sensitive-vendor-error"));
    }
    assert_eq!(
        exercise(false, &[Token, TooBig])
            .await
            .unwrap_err()
            .reason(),
        "BUDGET_EXCEEDED"
    );
}
