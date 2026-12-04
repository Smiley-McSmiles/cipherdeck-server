use std::path::Path;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use cipherdeck_server::api::{build_router, AppState};
use cipherdeck_server::auth::{hash_token, TokenVerifier};
use cipherdeck_server::config::UserAuthConfig;
use cipherdeck_server::rate_limit::RateLimiter;
use cipherdeck_server::storage::{sha256_hex, VaultStorage, CDECK_HEADER_LEN, CDECK_MAGIC};

fn make_cdeck_blob(tag: u8, extra_len: usize) -> Vec<u8> {
    let mut buf = vec![tag; CDECK_HEADER_LEN + extra_len];
    buf[0..8].copy_from_slice(CDECK_MAGIC);
    buf
}

async fn setup_app(
    dir: &Path,
    max_size: usize,
    backups_keep: usize,
    rate_limit: Option<(u32, u32)>,
) -> (axum::Router, String) {
    let token = "cd_test_token_1234567890abcdef".to_string();
    let hash = hash_token(&token).expect("hash token");
    let storage = VaultStorage::new(dir, max_size, backups_keep, true)
        .await
        .expect("storage init");
    let auth = TokenVerifier::new(
        vec![hash],
        Vec::new(),
        Vec::new(),
        [7u8; 32],
        3600,
        60,
    );
    let (rpm, afpm) = rate_limit.unwrap_or((1000, 100));
    let rate_limiter = RateLimiter::new(rate_limit.is_some(), rpm, afpm);

    let router = build_router(AppState {
        storage,
        auth,
        rate_limiter,
        trust_proxy: false,
    });
    (router, token)
}

async fn body_json(res: axum::response::Response) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn health_is_unauthenticated() {
    let dir = TempDir::new().unwrap();
    let (app, _) = setup_app(dir.path(), 1024 * 1024, 3, None).await;

    let res = app
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    let json = body_json(res).await;
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn auth_rejects_missing_and_invalid_tokens() {
    let dir = TempDir::new().unwrap();
    let (app, _) = setup_app(dir.path(), 1024 * 1024, 3, None).await;

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/vaults")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/vaults")
                .header(header::AUTHORIZATION, "Bearer wrong_token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn full_vault_sync_lifecycle_and_backups() {
    let dir = TempDir::new().unwrap();
    let (app, token) = setup_app(dir.path(), 1024 * 1024, 2, None).await;
    let auth_hdr = format!("Bearer {token}");

    let blob_v1 = make_cdeck_blob(0x11, 256);
    let sha_v1 = sha256_hex(&blob_v1);

    // 1. Initial upload -> 201 Created
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/personal.cdeck")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(blob_v1.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(
        res.headers().get(header::ETAG).unwrap(),
        &format!("\"{sha_v1}\"")
    );
    let meta1 = body_json(res).await;
    assert_eq!(meta1["vault_id"], "personal");
    assert_eq!(meta1["revision"], 1);
    assert_eq!(meta1["sha256"], sha_v1);

    // 2. Idempotent re-upload -> 200 OK, revision stays 1
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(blob_v1.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let meta1b = body_json(res).await;
    assert_eq!(meta1b["revision"], 1);

    // 3. Conditional GET with matching If-None-Match -> 304 Not Modified
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::IF_NONE_MATCH, format!("\"{sha_v1}\""))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);

    // 4. Download without If-None-Match -> 200 OK with exact bytes
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let downloaded = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(downloaded.as_ref(), blob_v1.as_slice());

    // 5. Update with wrong If-Match -> 409 Conflict with server_meta
    let blob_v2 = make_cdeck_blob(0x22, 512);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::IF_MATCH, "\"0000deadbeef\"")
                .body(Body::from(blob_v2.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let err_json = body_json(res).await;
    assert_eq!(err_json["error"], "conflict");
    assert_eq!(err_json["server_meta"]["sha256"], sha_v1);

    // 6. Update with matching If-Match -> 200 OK, revision 2, backup created
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header(header::IF_MATCH, format!("\"{sha_v1}\""))
                .body(Body::from(blob_v2.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let meta2 = body_json(res).await;
    assert_eq!(meta2["revision"], 2);

    let backup_dir = dir.path().join("backups").join("_default").join("personal");
    let backups: Vec<_> = std::fs::read_dir(&backup_dir).unwrap().collect();
    assert_eq!(backups.len(), 1);

    // 7. HEAD & meta & list
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("x-vault-revision").unwrap(), "2");

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let list_json = body_json(res).await;
    assert_eq!(list_json["vaults"].as_array().unwrap().len(), 1);

    // 8. Delete -> 204 No Content
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults/personal/meta")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rejects_traversal_bad_magic_and_oversized_payload() {
    let dir = TempDir::new().unwrap();
    let (app, token) = setup_app(dir.path(), 512, 1, None).await;
    let auth_hdr = format!("Bearer {token}");

    // Path traversal / invalid id
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults/..%2Fetc%2Fpasswd/meta")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Invalid magic
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/bad")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(vec![0u8; 128]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Oversized payload (> 512 bytes)
    let big = make_cdeck_blob(0x33, 600);
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/big")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn rate_limiter_blocks_excess_requests() {
    let dir = TempDir::new().unwrap();
    let (app, _) = setup_app(dir.path(), 1024, 1, Some((2, 2))).await;

    for _ in 0..2 {
        let res = app
            .clone()
            .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    let res = app
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn login_and_per_user_namespace_isolation() {
    let dir = TempDir::new().unwrap();
    let legacy_token = "cd_legacy_default_token".to_string();
    let legacy_hash = hash_token(&legacy_token).unwrap();
    let alice_hash = hash_token("alice-sync-secret").unwrap();
    let bob_hash = hash_token("bob-sync-secret").unwrap();

    let storage = VaultStorage::new(dir.path(), 1024 * 1024, 2, true)
        .await
        .unwrap();
    let auth = TokenVerifier::new(
        vec![legacy_hash],
        Vec::new(),
        vec![
            UserAuthConfig {
                username: "alice".into(),
                password_hash: alice_hash,
            },
            UserAuthConfig {
                username: "bob".into(),
                password_hash: bob_hash,
            },
        ],
        [42u8; 32],
        3600,
        60,
    );
    let app = build_router(AppState {
        storage,
        auth,
        rate_limiter: RateLimiter::new(false, 1000, 100),
        trust_proxy: false,
    });

    // Wrong password -> 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"username":"alice","password":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Alice login -> 200
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"alice","password":"alice-sync-secret"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let alice_login = body_json(res).await;
    assert_eq!(alice_login["username"], "alice");
    let alice_token = alice_login["token"].as_str().unwrap().to_string();
    assert!(alice_token.starts_with("cds_"));

    // Bob login -> 200
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"bob","password":"bob-sync-secret"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bob_login = body_json(res).await;
    let bob_token = bob_login["token"].as_str().unwrap().to_string();

    // Alice uploads personal.cdeck
    let alice_blob = make_cdeck_blob(0xAA, 128);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, format!("Bearer {alice_token}"))
                .body(Body::from(alice_blob.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(dir
        .path()
        .join("vaults")
        .join("alice")
        .join("personal.cdeck")
        .exists());

    // Bob cannot see or download Alice's vault
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults")
                .header(header::AUTHORIZATION, format!("Bearer {bob_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bob_list = body_json(res).await;
    assert_eq!(bob_list["vaults"].as_array().unwrap().len(), 0);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, format!("Bearer {bob_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Bob uploads his own personal.cdeck
    let bob_blob = make_cdeck_blob(0xBB, 128);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, format!("Bearer {bob_token}"))
                .body(Body::from(bob_blob.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    // Alice still downloads her own bytes
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults/personal")
                .header(header::AUTHORIZATION, format!("Bearer {alice_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let downloaded_alice = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(downloaded_alice.as_ref(), alice_blob.as_slice());

    // Legacy _default token also has its own isolated namespace
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/vaults")
                .header(header::AUTHORIZATION, format!("Bearer {legacy_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let legacy_list = body_json(res).await;
    assert_eq!(legacy_list["vaults"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn v2_pq_magic_and_downgrade_guard() {
    let tmp = TempDir::new().unwrap();
    let (app, token) = setup_app(tmp.path(), 1024 * 1024, 3, None).await;

    let make_v2 = |fill: u8, payload_len: usize| {
        let mut buf = Vec::with_capacity(128 + payload_len);
        buf.extend_from_slice(b"CDECK\x00\x02\x00");
        buf.resize(128 + payload_len, fill);
        buf
    };

    // Short v2 payload (< 128 bytes) rejected
    let short_v2 = b"CDECK\x00\x02\x00".repeat(12); // 96 bytes < 128
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/pqtest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(short_v2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Valid v2 upload succeeds with x-vault-format-version: 2
    let v2_blob = make_v2(0x22, 64);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/pqtest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(v2_blob))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(res.headers().get("x-vault-format-version").unwrap(), "2");

    // Overwriting v2 with v1 is blocked by downgrade guard
    let v1_blob = make_cdeck_blob(0x11, 64);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/pqtest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(v1_blob.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let body = body_json(res).await;
    assert!(body["message"]
        .as_str()
        .unwrap()
        .contains("version_downgrade_blocked"));

    // Explicit X-Allow-Downgrade: true overrides the guard
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/vaults/pqtest")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-allow-downgrade", "true")
                .body(Body::from(v1_blob))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("x-vault-format-version").unwrap(), "1");
}
