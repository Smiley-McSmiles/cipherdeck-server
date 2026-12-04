use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;

use crate::auth::{extract_bearer_token, AuthenticatedUser, TokenVerifier};
use crate::error::ApiError;
use crate::rate_limit::RateLimiter;
use crate::storage::{PutCondition, PutOutcome, VaultMeta, VaultStorage};

#[derive(Clone)]
pub struct AppState {
    pub storage: VaultStorage,
    pub auth: TokenVerifier,
    pub rate_limiter: RateLimiter,
    pub trust_proxy: bool,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct ListVaultsResponse {
    vaults: Vec<VaultMeta>,
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

pub fn build_router(state: AppState) -> Router {
    let max_body = state.storage.max_vault_size_bytes().saturating_add(64 * 1024);

    let v1_authed = Router::new()
        .route("/vaults", get(list_vaults))
        .route("/vaults/:vault_id/meta", get(get_vault_meta))
        .route(
            "/vaults/:vault_id",
            get(download_vault)
                .head(head_vault)
                .put(upload_vault)
                .delete(delete_vault),
        )
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    Router::new()
        .route("/health", get(health))
        .route("/api/v1/login", post(login))
        .nest("/api/v1", v1_authed)
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn client_ip(headers: &HeaderMap, req: &Request, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = xri.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }

    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    res
}

async fn rate_limit_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let ip = client_ip(req.headers(), &req, state.trust_proxy);
    if !state.rate_limiter.check_request(ip).await {
        return Err(ApiError::RateLimited("rate limit exceeded".into()));
    }
    Ok(next.run(req).await)
}

async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let ip = client_ip(req.headers(), &req, state.trust_proxy);
    if state.rate_limiter.is_auth_blocked(ip).await {
        return Err(ApiError::RateLimited(
            "too many failed authentication attempts".into(),
        ));
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let Some(token) = auth_header.and_then(extract_bearer_token) else {
        state.rate_limiter.record_auth_failure(ip).await;
        return Err(ApiError::Unauthorized(
            "missing or invalid Authorization: Bearer token".into(),
        ));
    };

    let Some(user) = state.auth.verify(token).await else {
        state.rate_limiter.record_auth_failure(ip).await;
        return Err(ApiError::Unauthorized("invalid bearer token".into()));
    };

    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
) -> Result<Response, ApiError> {
    let ip = client_ip(&headers, &req, state.trust_proxy);
    if state.rate_limiter.is_auth_blocked(ip).await {
        return Err(ApiError::RateLimited(
            "too many failed authentication attempts".into(),
        ));
    }

    let body = axum::body::to_bytes(req.into_body(), 16 * 1024)
        .await
        .map_err(|_| ApiError::BadRequest("invalid request body".into()))?;
    let payload: LoginRequest = serde_json::from_slice(&body)
        .map_err(|_| ApiError::BadRequest("invalid JSON login payload".into()))?;

    let username = payload.username.trim();
    if username.is_empty() || payload.password.is_empty() {
        return Err(ApiError::BadRequest(
            "username and password are required".into(),
        ));
    }

    let Some(res) = state.auth.login(username, &payload.password).await else {
        state.rate_limiter.record_auth_failure(ip).await;
        return Err(ApiError::Unauthorized(
            "invalid username or password".into(),
        ));
    };

    Ok((StatusCode::OK, Json(res)).into_response())
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

async fn list_vaults(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
) -> Result<Json<ListVaultsResponse>, ApiError> {
    let vaults = state.storage.list_vaults(&user.username).await?;
    Ok(Json(ListVaultsResponse { vaults }))
}

async fn get_vault_meta(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(vault_id): Path<String>,
) -> Result<Response, ApiError> {
    let meta = state.storage.get_meta(&user.username, &vault_id).await?;
    let mut res = Json(&meta).into_response();
    apply_meta_headers(res.headers_mut(), &meta);
    Ok(res)
}

async fn head_vault(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(vault_id): Path<String>,
) -> Result<Response, ApiError> {
    let meta = state.storage.get_meta(&user.username, &vault_id).await?;
    let mut res = StatusCode::OK.into_response();
    apply_meta_headers(res.headers_mut(), &meta);
    if let Ok(len_val) = HeaderValue::from_str(&meta.size_bytes.to_string()) {
        res.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    Ok(res)
}

async fn download_vault(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let if_none_match = parse_etag_header(headers.get(header::IF_NONE_MATCH));
    if let Some(ref client_sha) = if_none_match {
        let meta = state.storage.get_meta(&user.username, &vault_id).await?;
        if meta.sha256.eq_ignore_ascii_case(client_sha) {
            let mut res = StatusCode::NOT_MODIFIED.into_response();
            apply_meta_headers(res.headers_mut(), &meta);
            return Ok(res);
        }
    }

    let (meta, bytes) = state.storage.get_vault(&user.username, &vault_id).await?;
    let mut res = (StatusCode::OK, bytes).into_response();
    let res_headers = res.headers_mut();
    res_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(disp) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}.cdeck\"",
        meta.vault_id
    )) {
        res_headers.insert(header::CONTENT_DISPOSITION, disp);
    }
    apply_meta_headers(res_headers, &meta);
    Ok(res)
}

async fn upload_vault(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let condition = parse_put_condition(&headers)?;
    let allow_downgrade = headers
        .get("x-allow-downgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
        .unwrap_or(false);
    let (meta, outcome) = state
        .storage
        .put_vault_with_options(
            &user.username,
            &vault_id,
            body.to_vec(),
            condition,
            allow_downgrade,
        )
        .await?;

    let status = match outcome {
        PutOutcome::Created => StatusCode::CREATED,
        PutOutcome::Updated | PutOutcome::Unchanged => StatusCode::OK,
    };

    let mut res = (status, Json(&meta)).into_response();
    apply_meta_headers(res.headers_mut(), &meta);
    Ok(res)
}

async fn delete_vault(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(vault_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.storage.delete_vault(&user.username, &vault_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn apply_meta_headers(headers: &mut HeaderMap, meta: &VaultMeta) {
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", meta.sha256)) {
        headers.insert(header::ETAG, etag);
    }
    if let Ok(rev) = HeaderValue::from_str(&meta.revision.to_string()) {
        headers.insert("x-vault-revision", rev);
    }
    if let Ok(sha) = HeaderValue::from_str(&meta.sha256) {
        headers.insert("x-vault-sha256", sha);
    }
    if let Ok(ver) = HeaderValue::from_str(&meta.format_version.to_string()) {
        headers.insert("x-vault-format-version", ver);
    }
}

fn parse_etag_header(val: Option<&HeaderValue>) -> Option<String> {
    let raw = val?.to_str().ok()?.trim();
    let unquoted = raw
        .strip_prefix("W/")
        .unwrap_or(raw)
        .trim_matches('"')
        .trim();
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted.to_string())
    }
}

fn parse_put_condition(headers: &HeaderMap) -> Result<PutCondition, ApiError> {
    if let Some(inm) = headers.get(header::IF_NONE_MATCH) {
        let raw = inm
            .to_str()
            .map_err(|_| ApiError::BadRequest("invalid If-None-Match header".into()))?
            .trim();
        if raw == "*" {
            return Ok(PutCondition::IfNoneMatchStar);
        }
    }

    if let Some(im) = headers.get(header::IF_MATCH) {
        let parsed = parse_etag_header(Some(im))
            .ok_or_else(|| ApiError::BadRequest("invalid If-Match header".into()))?;
        return Ok(PutCondition::IfMatch(parsed));
    }

    Ok(PutCondition::None)
}
