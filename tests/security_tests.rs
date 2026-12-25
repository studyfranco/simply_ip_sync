//! Named-attack tests: inbound HMAC verification, anti-replay, and outbound signature generation
//! against a mock `simply_ip_vault` endpoint.

pub mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use sea_orm::EntityTrait;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn valid_signed_request_is_accepted() {
    let (_conn, state, master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);
    let req = common::signed_request(&master, "GET", "/api/auth/me", None);
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn missing_signature_header_is_rejected() {
    let (_conn, state, _master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);
    let mut req = Request::builder()
        .method("GET")
        .uri("/api/auth/me")
        .header("X-API-Key", "whatever")
        .header("X-Timestamp", "1700000000")
        .body(Body::empty())
        .expect("build");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            55555,
        ))));
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn tampered_signature_is_rejected() {
    let (_conn, state, master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);
    let mut req = common::signed_request(&master, "GET", "/api/auth/me", None);
    req.headers_mut().insert(
        "X-Signature-256",
        "sha256=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
            .parse()
            .unwrap(),
    );
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn stale_timestamp_outside_skew_window_is_rejected() {
    let (_conn, state, master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);

    let stale_ts = (time::OffsetDateTime::now_utc().unix_timestamp() - 3600).to_string();
    let signature = simply_ip_sync::crypto::compute_signature(
        &master.signing_secret,
        "GET",
        "/api/auth/me",
        &stale_ts,
        b"",
    )
    .expect("sign");
    let mut req = Request::builder()
        .method("GET")
        .uri("/api/auth/me")
        .header("X-API-Key", master.plaintext_key.clone())
        .header("X-Timestamp", stale_ts)
        .header("X-Signature-256", signature)
        .body(Body::empty())
        .expect("build");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            55555,
        ))));
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn replayed_signature_is_rejected_on_second_use() {
    let (_conn, state, master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);

    // One signature, computed once, sent twice — the second use must be rejected even though it
    // is byte-identical to the first (a genuinely fresh request would carry a new timestamp).
    let target = "/api/keys";
    let ts = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let sig =
        simply_ip_sync::crypto::compute_signature(&master.signing_secret, "GET", target, &ts, b"")
            .unwrap();
    let build = || {
        let mut req = Request::builder()
            .method("GET")
            .uri(target)
            .header("X-API-Key", master.plaintext_key.clone())
            .header("X-Timestamp", ts.clone())
            .header("X-Signature-256", sig.clone())
            .body(Body::empty())
            .expect("build");
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                55555,
            ))));
        req
    };

    let resp_first = app.clone().oneshot(build()).await.expect("response");
    assert_eq!(
        resp_first.status(),
        StatusCode::OK,
        "first use of a signature must be accepted"
    );
    let resp_second = app.oneshot(build()).await.expect("response");
    assert_eq!(
        resp_second.status(),
        StatusCode::UNAUTHORIZED,
        "a replayed signature must be rejected"
    );
}

#[tokio::test]
async fn bound_ips_restricts_access_to_permitted_cidr() {
    use sea_orm::{ActiveModelTrait, IntoActiveModel};
    let (conn, state, master) = common::setup().await;

    // A daughter key bound to a CIDR that excludes the test harness's fixed loopback source.
    let daughter =
        common::insert_key(&conn, "Restricted", false, false, false, Some(master.id)).await;
    let key_row = simply_ip_sync::entities::prelude::ApiKey::find_by_id(daughter.id)
        .one(&conn)
        .await
        .unwrap()
        .unwrap();
    let mut active = key_row.into_active_model();
    active.bound_ips = sea_orm::Set(Some("10.0.0.0/8".to_owned()));
    active.update(&conn).await.unwrap();

    let app = simply_ip_sync::create_app(state);
    let req = common::signed_request(&daughter, "GET", "/api/auth/me", None);
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// Builds a signed `GET /api/auth/me` request from `peer`, optionally carrying an
/// `X-Forwarded-For` header — used by the trusted-proxy tests below, which need control over the
/// TCP peer address that `common::signed_request` always fixes at `127.0.0.1:55555`.
fn signed_request_from_peer(
    key: &common::TestKey,
    peer: std::net::IpAddr,
    forwarded_for: Option<&str>,
) -> Request<Body> {
    let target = "/api/auth/me";
    let (api_key, timestamp, signature) = common::sign(key, "GET", target, b"");
    let mut builder = Request::builder()
        .method("GET")
        .uri(target)
        .header("X-API-Key", api_key)
        .header("X-Timestamp", timestamp)
        .header("X-Signature-256", signature);
    if let Some(xff) = forwarded_for {
        builder = builder.header("X-Forwarded-For", xff);
    }
    let mut req = builder.body(Body::empty()).expect("build");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            peer, 55555,
        )));
    req
}

/// A caller reaching the service through a proxy address listed in `TRUSTED_PROXIES` may supply
/// `X-Forwarded-For`, and the resolved client IP (the *forwarded* address, not the proxy's own) is
/// what `bound_ips` is checked against — this is what lets a key be scoped to real end-client
/// ranges sitting behind a load balancer.
#[tokio::test]
async fn trusted_proxy_forwarded_client_ip_is_checked_against_bound_ips() {
    use sea_orm::{ActiveModelTrait, IntoActiveModel};
    let (conn, mut state, master) = common::setup().await;

    let daughter =
        common::insert_key(&conn, "ProxiedCaller", false, false, false, Some(master.id)).await;
    let key_row = simply_ip_sync::entities::prelude::ApiKey::find_by_id(daughter.id)
        .one(&conn)
        .await
        .unwrap()
        .unwrap();
    let mut active = key_row.into_active_model();
    active.bound_ips = sea_orm::Set(Some("203.0.113.0/24".to_owned()));
    active.update(&conn).await.unwrap();

    // The peer (127.0.0.1) is a trusted load balancer; the real client sits behind it.
    state.trusted_proxies = simply_ip_sync::config::TrustedProxies::new(vec![
        "127.0.0.1/32"
            .parse()
            .map(simply_ip_sync::config::ProxyMatcher::Network)
            .unwrap(),
    ]);

    let app = simply_ip_sync::create_app(state);
    let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let req = signed_request_from_peer(&daughter, peer, Some("203.0.113.7"));
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a forwarded client IP inside bound_ips, relayed through a trusted proxy, must be permitted"
    );
}

/// The zero-trust counterpart of the test above: a caller connecting from an **untrusted** peer
/// cannot use `X-Forwarded-For` to spoof its way past `bound_ips` by simply claiming to be an
/// address the key is scoped to — `resolve_client_ip` must ignore the header entirely unless the
/// TCP peer itself is a trusted proxy, falling back to the (here, disallowed) peer address.
#[tokio::test]
async fn spoofed_forwarded_for_from_an_untrusted_peer_does_not_bypass_bound_ips() {
    use sea_orm::{ActiveModelTrait, IntoActiveModel};
    let (conn, mut state, master) = common::setup().await;

    let daughter =
        common::insert_key(&conn, "SpoofAttempt", false, false, false, Some(master.id)).await;
    let key_row = simply_ip_sync::entities::prelude::ApiKey::find_by_id(daughter.id)
        .one(&conn)
        .await
        .unwrap()
        .unwrap();
    let mut active = key_row.into_active_model();
    active.bound_ips = sea_orm::Set(Some("203.0.113.0/24".to_owned()));
    active.update(&conn).await.unwrap();

    // Nothing is trusted — the peer below must be evaluated on its own address, never on a
    // header it supplies about itself.
    state.trusted_proxies = simply_ip_sync::config::TrustedProxies::default();

    let app = simply_ip_sync::create_app(state);
    let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    // Forges an X-Forwarded-For claiming to be an address inside bound_ips.
    let req = signed_request_from_peer(&daughter, peer, Some("203.0.113.7"));
    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a forged X-Forwarded-For from an untrusted peer must never widen bound_ips access"
    );
}

/// Outbound signature generation: `client::post_batch` must sign requests to a remote vault with
/// a `CANONICAL_V1` HMAC the remote side can verify with the shared secret.
#[tokio::test]
async fn outbound_post_batch_signs_correctly() {
    let mock_server = MockServer::start().await;
    let shared_secret = "outbound-test-secret";

    Mock::given(method("POST"))
        .and(path("/api/records/batch"))
        .and(header("X-API-Key", "remote-key"))
        .respond_with(move |req: &wiremock::Request| {
            let sig_header = req.headers.get("X-Signature-256").expect("signature header present").to_str().expect("utf8");
            let ts_header = req.headers.get("X-Timestamp").expect("timestamp header present").to_str().expect("utf8");
            let target = "/api/records/batch";
            let digest = simply_ip_sync::crypto::verify_signature(
                shared_secret,
                "POST",
                target,
                ts_header,
                &req.body,
                sig_header,
            );
            assert!(digest.is_some(), "remote side must be able to verify the outbound signature");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "created": 1, "updated": 0, "restored": 0, "locked_skipped": 0, "soft_deleted": 0, "linked": 1
            }))
        })
        .mount(&mock_server)
        .await;

    let cipher = simply_ip_sync::crypto::SecretCipher::Plaintext;
    let sealed_secret = cipher.seal(shared_secret).expect("seal");
    let endpoint = simply_ip_sync::entities::vault_endpoint::Model {
        id: uuid::Uuid::new_v4(),
        name: "MockVault".to_owned(),
        target_url: mock_server.uri(),
        api_key: "remote-key".to_owned(),
        signing_secret: sealed_secret,
        description: None,
        owner_key_id: None,
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    let http = simply_ip_sync::client::build_http_client().expect("http client");
    let records = vec![simply_ip_sync::client::BatchRecordInput {
        target_address: "1.2.3.4".to_owned(),
        cause: None,
        is_deleted: None,
        created_at: None,
        updated_at: None,
        last_seen_at: None,
        deleted_at: None,
    }];
    let result = simply_ip_sync::client::post_batch(
        &http,
        &cipher,
        &endpoint,
        "test-group",
        &records,
        simply_ip_sync::client::BatchMode::Upsert,
    )
    .await
    .expect("post_batch succeeds");
    assert_eq!(result.created, 1);
}

/// Outbound signature generation for the *delta-fetch* side: `client::get_ips_delta` must sign
/// `GET {target_url}/api/ips?...` with the query string included in the signed target (matching
/// `simply_ip_vault`'s own rule that `CANONICAL_V1`'s target is path *plus* query — a signature
/// computed over the bare path alone would let a tampered query string, e.g. flipping
/// `include_deleted=true` to `false`, sail through unnoticed). Also pins the exact query parameter
/// names/values a correct request must carry, since a peer project's vault fixed a real bug this
/// session where `since` filtering silently excluded records deleted after their last-seen
/// timestamp (`example/simply_ip_vault` 2026-08-17) — the client side of that contract is "always
/// ask with `include_deleted=true`", and this test is what would catch a regression on our side of
/// that assumption.
#[tokio::test]
async fn outbound_get_ips_delta_signs_correctly_with_since_and_include_deleted() {
    let mock_server = MockServer::start().await;
    let shared_secret = "outbound-delta-test-secret";
    let since = time::OffsetDateTime::now_utc() - time::Duration::hours(1);

    Mock::given(method("GET"))
        .and(path("/api/ips"))
        .respond_with(move |req: &wiremock::Request| {
            let sig_header = req.headers.get("X-Signature-256").expect("signature header present").to_str().expect("utf8");
            let ts_header = req.headers.get("X-Timestamp").expect("timestamp header present").to_str().expect("utf8");
            let target = format!("{}?{}", req.url.path(), req.url.query().expect("query string present"));
            let digest = simply_ip_sync::crypto::verify_signature(shared_secret, "GET", &target, ts_header, b"", sig_header);
            assert!(digest.is_some(), "remote side must be able to verify the outbound signature, including the query string");

            let params: std::collections::HashMap<_, _> = req.url.query_pairs().into_owned().collect();
            assert_eq!(params.get("group_name"), Some(&"delta-group".to_owned()));
            assert_eq!(params.get("include_deleted"), Some(&"true".to_owned()), "the client must always request tombstones");
            assert_eq!(params.get("since"), Some(&since.unix_timestamp().to_string()));
            assert!(params.contains_key("limit"));
            assert!(params.contains_key("offset"));

            ResponseTemplate::new(200).set_body_json(Vec::<serde_json::Value>::new())
        })
        .mount(&mock_server)
        .await;

    let cipher = simply_ip_sync::crypto::SecretCipher::Plaintext;
    let sealed_secret = cipher.seal(shared_secret).expect("seal");
    let endpoint = simply_ip_sync::entities::vault_endpoint::Model {
        id: uuid::Uuid::new_v4(),
        name: "MockSourceVault".to_owned(),
        target_url: mock_server.uri(),
        api_key: "remote-key".to_owned(),
        signing_secret: sealed_secret,
        description: None,
        owner_key_id: None,
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    let http = simply_ip_sync::client::build_http_client().expect("http client");
    let records = simply_ip_sync::client::get_ips_delta(
        &http,
        &cipher,
        &endpoint,
        "delta-group",
        Some(since),
        true,
    )
    .await
    .expect("get_ips_delta succeeds");
    assert!(records.is_empty());
}

/// Regression test: a `target_url` configured behind a reverse-proxy subpath (a real production
/// shape, e.g. `https://host/direct/ip_vault/`) must (1) keep that subpath in the actual request
/// URL, and (2) sign only the *bare* endpoint path, `/api/ips`, never the subpath. Both were real,
/// separate bugs, found in sequence against the same production endpoint:
///
/// - `client::join_endpoint` replaced a `base.join("/api/ips")` call — a leading-slash argument to
///   `Url::join` is an RFC 3986 §5.3 absolute-path reference, which silently discards the entirety
///   of `base`'s own path — so the prior code dropped `/direct/ip_vault` and sent every delta
///   fetch to the bare domain root instead. That surfaced as a clean `500` from whatever unrelated
///   service happened to sit at the domain root, while the real vault never saw the request at
///   all.
/// - Once that was fixed, the request reached the real vault, which then rejected it with `401
///   invalid X-Signature-256`: the vault's own router mounts everything under a literal
///   `.nest("/api", ...)` at its root (same architecture as this service — see
///   `simply_ip_vault::middleware::signed_target`'s doc comment), so the *only* deployment shape
///   that can work at all is one where the reverse proxy strips the subpath before forwarding —
///   confirmed directly from the vault's own log line, which recorded the request path it actually
///   verified against as the bare `/api/ips`, no `/direct/ip_vault` prefix. Signing `url.path()`
///   (which includes `target_url`'s own subpath, since that subpath is part of the real request
///   URL) produced a signature the remote vault could never verify.
///
/// Both existing outbound tests above use a bare-root mock URL, so neither would have caught
/// either bug; this test deliberately configures `target_url` with a non-trivial path.
#[tokio::test]
async fn outbound_get_ips_delta_preserves_a_reverse_proxy_subpath_in_target_url() {
    let mock_server = MockServer::start().await;
    let shared_secret = "outbound-subpath-test-secret";

    Mock::given(method("GET"))
        // The request itself must still carry the subpath -- this is where the proxy expects it.
        .and(path("/direct/ip_vault/api/ips"))
        .respond_with(move |req: &wiremock::Request| {
            let sig_header = req
                .headers
                .get("X-Signature-256")
                .expect("signature header present")
                .to_str()
                .expect("utf8");
            let ts_header = req
                .headers
                .get("X-Timestamp")
                .expect("timestamp header present")
                .to_str()
                .expect("utf8");
            // But the SIGNED target must be the bare endpoint path -- matching what a real vault's
            // own router (stripped-prefix, the only working config) actually verifies against.
            let target = format!(
                "/api/ips?{}",
                req.url.query().expect("query string present")
            );
            let digest = simply_ip_sync::crypto::verify_signature(
                shared_secret,
                "GET",
                &target,
                ts_header,
                b"",
                sig_header,
            );
            assert!(
                digest.is_some(),
                "remote side must be able to verify the outbound signature against the bare path"
            );
            ResponseTemplate::new(200).set_body_json(Vec::<serde_json::Value>::new())
        })
        .mount(&mock_server)
        .await;

    let cipher = simply_ip_sync::crypto::SecretCipher::Plaintext;
    let sealed_secret = cipher.seal(shared_secret).expect("seal");
    let endpoint = simply_ip_sync::entities::vault_endpoint::Model {
        id: uuid::Uuid::new_v4(),
        name: "MainServ".to_owned(),
        target_url: format!("{}/direct/ip_vault/", mock_server.uri()),
        api_key: "remote-key".to_owned(),
        signing_secret: sealed_secret,
        description: None,
        owner_key_id: None,
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    let http = simply_ip_sync::client::build_http_client().expect("http client");
    let records =
        simply_ip_sync::client::get_ips_delta(&http, &cipher, &endpoint, "delta-group", None, true)
            .await
            .expect("get_ips_delta succeeds");
    assert!(records.is_empty());
}

/// Same regression, on the push side (`post_batch` / `join_endpoint`'s other call site). Not yet
/// manifesting in the reported bug (no push had been attempted against the affected endpoint), but
/// equally broken before this fix — same `base.join("/api/records/batch")` foot-gun, and the same
/// subsequent bare-path signing requirement once that first bug was fixed.
#[tokio::test]
async fn outbound_post_batch_preserves_a_reverse_proxy_subpath_in_target_url() {
    let mock_server = MockServer::start().await;
    let shared_secret = "outbound-subpath-batch-secret";

    Mock::given(method("POST"))
        // The request itself must still carry the subpath -- this is where the proxy expects it.
        .and(path("/direct/ip_vault/api/records/batch"))
        .and(header("X-API-Key", "remote-key"))
        .respond_with(move |req: &wiremock::Request| {
            let sig_header = req.headers.get("X-Signature-256").expect("signature header present").to_str().expect("utf8");
            let ts_header = req.headers.get("X-Timestamp").expect("timestamp header present").to_str().expect("utf8");
            // But the SIGNED target must be the bare endpoint path -- matching what a real vault's
            // own router (stripped-prefix, the only working config) actually verifies against.
            let target = "/api/records/batch";
            let digest = simply_ip_sync::crypto::verify_signature(shared_secret, "POST", target, ts_header, &req.body, sig_header);
            assert!(digest.is_some(), "remote side must be able to verify the outbound signature against the bare path");
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "created": 1, "updated": 0, "restored": 0, "locked_skipped": 0, "soft_deleted": 0, "linked": 1
            }))
        })
        .mount(&mock_server)
        .await;

    let cipher = simply_ip_sync::crypto::SecretCipher::Plaintext;
    let sealed_secret = cipher.seal(shared_secret).expect("seal");
    let endpoint = simply_ip_sync::entities::vault_endpoint::Model {
        id: uuid::Uuid::new_v4(),
        name: "MainServ".to_owned(),
        target_url: format!("{}/direct/ip_vault/", mock_server.uri()),
        api_key: "remote-key".to_owned(),
        signing_secret: sealed_secret,
        description: None,
        owner_key_id: None,
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    let http = simply_ip_sync::client::build_http_client().expect("http client");
    let records = vec![simply_ip_sync::client::BatchRecordInput {
        target_address: "1.2.3.4".to_owned(),
        cause: None,
        is_deleted: None,
        created_at: None,
        updated_at: None,
        last_seen_at: None,
        deleted_at: None,
    }];
    let result = simply_ip_sync::client::post_batch(
        &http,
        &cipher,
        &endpoint,
        "test-group",
        &records,
        simply_ip_sync::client::BatchMode::Upsert,
    )
    .await
    .expect("post_batch succeeds");
    assert_eq!(result.created, 1);
}

/// A tamper test on a large body must flip a byte in the *middle* of the payload, not just
/// truncate or prefix it — a signature scheme covering only a prefix (e.g. a buggy streaming-HMAC
/// implementation that stops reading early) would still catch a truncated/prepended tamper but
/// miss one buried deep in an otherwise-untouched body. Adapted from a pattern audited in
/// `example/simply_hook_executor/scripts/test_e2e.sh` (§25) — reproduced here as a fast in-process
/// Rust test rather than a real-socket E2E curl round-trip, since the property under test
/// (`middleware.rs`'s inbound verification covers the whole buffered body) doesn't need a real
/// socket to prove.
#[tokio::test]
async fn tampering_a_single_byte_deep_in_a_large_body_is_still_detected() {
    let (_conn, state, master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);

    let targets: Vec<serde_json::Value> = (0..2000)
        .map(|i| serde_json::json!({"vault_endpoint_id": uuid::Uuid::new_v4(), "target_group_name": format!("group-{i}")}))
        .collect();
    let payload = serde_json::json!({
        "name": format!("large-payload-source-{}", uuid::Uuid::new_v4()),
        "source_url": "http://127.0.0.1:1/feed.txt",
        "cron_schedule": "0 0 * * *",
        "target_group_name": "g",
        "targets": targets,
    });
    let body_bytes = serde_json::to_vec(&payload).expect("serialize");
    assert!(
        body_bytes.len() > 100_000,
        "the payload must be large enough that a prefix-only signature bug wouldn't be caught by chance"
    );

    let timestamp = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let valid_signature = simply_ip_sync::crypto::compute_signature(
        &master.signing_secret,
        "POST",
        "/api/destination-groups",
        &timestamp,
        &body_bytes,
    )
    .expect("sign");

    // Flip one byte at the exact midpoint of the body — deliberately far from both the start and
    // end, where a partial-coverage bug would be most likely to still (wrongly) verify.
    let mut tampered_body = body_bytes.clone();
    let midpoint = tampered_body.len() / 2;
    tampered_body[midpoint] ^= 0xFF;

    let mut req = Request::builder()
        .method("POST")
        .uri("/api/destination-groups")
        .header("X-API-Key", master.plaintext_key.clone())
        .header("X-Timestamp", timestamp)
        .header("X-Signature-256", valid_signature)
        .header("Content-Type", "application/json")
        .body(Body::from(tampered_body))
        .expect("build");
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            55555,
        ))));

    let resp = app.oneshot(req).await.expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "a signature computed over the untampered body must not verify a body mutated deep in its middle"
    );
}

/// Two genuinely concurrent, distinctly-signed requests replaying the exact same
/// `(key, digest)` pair — proves `ReplayGuard::check_and_record`'s check-then-insert is atomic
/// under real concurrent access, not merely under the sequential reuse
/// `replayed_signature_is_rejected_on_second_use` above exercises. Adapted from a pattern audited
/// in `example/simply_ip_exporter/tests/integration.rs`
/// (`two_concurrent_identical_signed_requests_only_one_succeeds`): fire both through `tokio::join!` against the same shared-state
/// router (cloning `Router` clones a handle to the same `Arc`-backed state, not a private copy).
#[tokio::test]
async fn two_concurrent_replays_of_the_same_signature_only_one_succeeds() {
    let (_conn, state, master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);

    let target = "/api/auth/me";
    let ts = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let sig =
        simply_ip_sync::crypto::compute_signature(&master.signing_secret, "GET", target, &ts, b"")
            .expect("sign");
    let build = || {
        let mut req = Request::builder()
            .method("GET")
            .uri(target)
            .header("X-API-Key", master.plaintext_key.clone())
            .header("X-Timestamp", ts.clone())
            .header("X-Signature-256", sig.clone())
            .body(Body::empty())
            .expect("build");
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                55555,
            ))));
        req
    };

    let app_a = app.clone();
    let app_b = app.clone();
    let (resp_a, resp_b) = tokio::join!(app_a.oneshot(build()), app_b.oneshot(build()));
    let status_a = resp_a.expect("response a").status();
    let status_b = resp_b.expect("response b").status();

    let mut statuses = vec![status_a, status_b];
    statuses.sort_by_key(axum::http::StatusCode::as_u16);
    assert_eq!(
        statuses,
        vec![StatusCode::OK, StatusCode::UNAUTHORIZED],
        "exactly one of two genuinely concurrent requests carrying the identical signature must succeed, the other rejected as a replay"
    );
}

#[tokio::test]
async fn vault_endpoint_api_key_is_sealed_at_rest_and_legacy_plaintext_opens() {
    use sea_orm::{ActiveModelTrait, ColumnTrait, QueryFilter, Set};

    let (conn, mut state, master) = common::setup().await;
    let cipher_arc = std::sync::Arc::new(
        simply_ip_sync::crypto::SecretCipher::from_hex_key(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .expect("valid key"),
    );
    state.cipher = cipher_arc.clone();

    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/ips"))
        .and(header("X-API-Key", "sealed-remote-api-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
        .mount(&mock)
        .await;

    let app = simply_ip_sync::create_app(state);
    let create_req = common::signed_request(
        &master,
        "POST",
        "/api/vaults",
        Some(&serde_json::json!({
            "name": "encrypted-vault",
            "target_url": mock.uri(),
            "api_key": "sealed-remote-api-key",
            "signing_secret": "sealed-remote-signing-secret"
        })),
    );
    let create_resp = app.oneshot(create_req).await.expect("create vault resp");
    assert_eq!(create_resp.status(), StatusCode::OK);

    let stored = simply_ip_sync::entities::vault_endpoint::Entity::find()
        .filter(simply_ip_sync::entities::vault_endpoint::Column::Name.eq("encrypted-vault"))
        .one(&conn)
        .await
        .expect("query")
        .expect("vault present");

    assert!(
        stored.api_key.starts_with("v1.xchacha20poly1305."),
        "vault_endpoints.api_key must be sealed at rest, got {}",
        stored.api_key
    );
    assert!(
        stored.signing_secret.starts_with("v1.xchacha20poly1305."),
        "vault_endpoints.signing_secret must be sealed at rest"
    );

    let http = simply_ip_sync::client::build_http_client().expect("http client");
    let fetched = simply_ip_sync::client::get_ips_delta(
        &http,
        cipher_arc.as_ref(),
        &stored,
        "bans",
        None,
        false,
    )
    .await
    .expect("sealed endpoint call succeeds");
    assert!(fetched.is_empty());

    // Backward compatibility: pre-encryption DB rows stored raw plaintext api_key.
    Mock::given(method("GET"))
        .and(path("/api/ips"))
        .and(header("X-API-Key", "legacy-raw-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
        .mount(&mock)
        .await;

    let legacy_row = simply_ip_sync::entities::vault_endpoint::ActiveModel {
        id: Set(uuid::Uuid::new_v4()),
        name: Set("legacy-vault".to_owned()),
        target_url: Set(mock.uri()),
        api_key: Set("legacy-raw-key".to_owned()),
        signing_secret: Set(cipher_arc.seal("legacy-secret").expect("seal")),
        description: Set(None),
        owner_key_id: Set(Some(master.id)),
        created_at: Set(time::OffsetDateTime::now_utc()),
        updated_at: Set(time::OffsetDateTime::now_utc()),
    }
    .insert(&conn)
    .await
    .expect("insert legacy");

    let fetched_legacy = simply_ip_sync::client::get_ips_delta(
        &http,
        cipher_arc.as_ref(),
        &legacy_row,
        "bans",
        None,
        false,
    )
    .await
    .expect("legacy unprefixed api_key must remain readable");
    assert!(fetched_legacy.is_empty());
}

#[tokio::test]
async fn audit_logs_until_filter_is_inclusive() {
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, ExprTrait, Set,
        sea_query::{Expr, Query},
    };

    let (conn, state, master) = common::setup().await;
    let exact_ts = time::macros::datetime!(2026-11-22 12:00:00.123 UTC);
    let legacy_id = uuid::Uuid::new_v4();
    for id in [legacy_id, uuid::Uuid::new_v4()] {
        simply_ip_sync::entities::audit_log::ActiveModel {
            id: Set(id),
            api_key_id: Set(Some(master.id)),
            api_key_name: Set("Master".to_owned()),
            api_key_prefix: Set(master.plaintext_key.chars().take(8).collect()),
            action: Set("INCLUSIVE_PROBE".to_owned()),
            target_resource: Set(None),
            client_ip: Set("127.0.0.1".to_owned()),
            details: Set(None),
            timestamp: Set(exact_ts),
        }
        .insert(&conn)
        .await
        .expect("insert audit row");
    }

    conn.execute(
        Query::update()
            .table("audit_logs")
            .value("timestamp", "2026-11-22T12:00:00.123000+00:00")
            .and_where(Expr::col("id").eq(legacy_id)),
    )
    .await
    .expect("seed an equivalent legacy spelling");

    let app = simply_ip_sync::create_app(state);
    let until_str = exact_ts
        .format(&time::format_description::well_known::Rfc3339)
        .expect("format timestamp");
    let uri = format!("/api/audit-logs?action=INCLUSIVE_PROBE&since={until_str}&until={until_str}");
    let req = common::signed_request(&master, "GET", &uri, None);
    let resp = app.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(
        rows.len(),
        2,
        "both stored timestamp formats must match the inclusive bounds"
    );
    assert!(
        rows.iter()
            .all(|row| row["timestamp"] == "2026-11-22T12:00:00.123Z")
    );
}

#[tokio::test]
async fn vault_client_refuses_redirects_on_post_batch_and_get_ips_delta() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/records/batch"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/redirected"))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/ips"))
        .respond_with(ResponseTemplate::new(301).insert_header("Location", "/redirected"))
        .mount(&mock_server)
        .await;
    Mock::given(path("/redirected"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let cipher = simply_ip_sync::crypto::SecretCipher::Plaintext;
    let sealed_secret = cipher.seal("vault-redirect-test-secret").expect("seal");
    let endpoint = simply_ip_sync::entities::vault_endpoint::Model {
        id: uuid::Uuid::new_v4(),
        name: "RedirectingVault".to_owned(),
        target_url: mock_server.uri(),
        api_key: "remote-key".to_owned(),
        signing_secret: sealed_secret,
        description: None,
        owner_key_id: None,
        created_at: time::OffsetDateTime::now_utc(),
        updated_at: time::OffsetDateTime::now_utc(),
    };
    let http = simply_ip_sync::client::build_http_client().expect("http client");

    let batch_err = simply_ip_sync::client::post_batch(
        &http,
        &cipher,
        &endpoint,
        "test-group",
        &[],
        simply_ip_sync::client::BatchMode::FullReplace,
    )
    .await
    .unwrap_err();
    assert!(
        batch_err.to_string().contains("302"),
        "expected 302 rejection on post_batch, got: {batch_err}"
    );

    let delta_err =
        simply_ip_sync::client::get_ips_delta(&http, &cipher, &endpoint, "test-group", None, true)
            .await
            .unwrap_err();
    assert!(
        delta_err.to_string().contains("301"),
        "expected 301 rejection on get_ips_delta, got: {delta_err}"
    );

    let received = mock_server
        .received_requests()
        .await
        .expect("recording enabled");
    assert!(
        received.iter().all(|req| req.url.path() != "/redirected"),
        "vault client must never follow redirects"
    );
}

#[tokio::test]
async fn security_headers_are_set_on_all_responses() {
    const EXPECTED_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; \
frame-ancestors 'none'";

    let (_conn, state, _master) = common::setup().await;
    let app = simply_ip_sync::create_app(state);

    for (uri, expected_status) in [
        ("/health", StatusCode::OK),
        ("/api/auth/me", StatusCode::UNAUTHORIZED),
        ("/missing-route", StatusCode::NOT_FOUND),
    ] {
        let mut req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .expect("build request");
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                55555,
            ))));

        let resp = app.clone().oneshot(req).await.expect("response");
        assert_eq!(
            resp.status(),
            expected_status,
            "unexpected status for {uri}"
        );
        let headers = resp.headers();
        assert_eq!(
            headers
                .get(axum::http::header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(EXPECTED_CSP),
            "missing or mismatched CSP on {uri}"
        );
        assert_eq!(
            headers
                .get(axum::http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "missing or mismatched X-Content-Type-Options on {uri}"
        );
        assert_eq!(
            headers
                .get(axum::http::header::X_FRAME_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("DENY"),
            "missing or mismatched X-Frame-Options on {uri}"
        );
        assert_eq!(
            headers
                .get(axum::http::header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "missing or mismatched Referrer-Policy on {uri}"
        );
    }
}
