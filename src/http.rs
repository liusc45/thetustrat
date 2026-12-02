//! Axum front end: MCP over Streamable HTTP at `/mcp` plus a JSON mirror of the
//! same core under `/v1`. Same guardrails as the stdio server — it never runs
//! what it generates. Binds to loopback unless `THETUSTRAT_HTTP_TOKEN` is set.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    extract::rejection::JsonRejection,
    extract::{Query, State},
    http::{header, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager,
    tower::{StreamableHttpServerConfig, StreamableHttpService},
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::apk::{self, KeystoreRef, Via};
use crate::config::{self, Config, RunContext};
use crate::doctor;
use crate::error::FatratError;
use crate::listener::{self, ListenerSpec};
use crate::mcp::FatratMcpServer;
use crate::msfvenom::{self, Artifact};
use crate::post::{self, PostOptions, PostScript};
use crate::spec::{Lhost, PayloadSpec, RouteId};
use crate::tools;

const DEFAULT_ADDR: &str = "127.0.0.1:8787";

#[derive(Clone)]
pub struct AppState {
    home: std::path::PathBuf,
    config: Config,
    token: Option<String>,
    allowed_hosts: Arc<[String]>,
    pub build_slots: Arc<Semaphore>,
}

impl AppState {
    fn run_ctx(&self) -> Result<RunContext, FatratError> {
        RunContext::new(&self.home, &self.config)
    }
}

pub fn parse_addr(addr: Option<&str>) -> Result<SocketAddr, FatratError> {
    let addr = addr.unwrap_or(DEFAULT_ADDR);
    addr.parse().map_err(|_| FatratError::Spec {
        field: "/addr".into(),
        value: addr.into(),
        reason: "expected ip:port, e.g. 127.0.0.1:8787".into(),
    })
}

pub async fn serve(addr: SocketAddr) -> Result<(), FatratError> {
    let home = config::thetustrat_home()?;
    let config = Config::load(&home)?;
    let token = std::env::var("THETUSTRAT_HTTP_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    if !addr.ip().is_loopback() && token.is_none() {
        return Err(FatratError::Spec {
            field: "/addr".into(),
            value: addr.to_string(),
            reason: "binding outside loopback requires THETUSTRAT_HTTP_TOKEN".into(),
        });
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let app = router(AppState::new(home, config, token, listener.local_addr()?));
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| FatratError::Tool(format!("http server: {e}")))
}

impl AppState {
    pub fn new(
        home: std::path::PathBuf,
        config: Config,
        token: Option<String>,
        addr: SocketAddr,
    ) -> Self {
        let port = addr.port();
        let mut allowed_hosts = if addr.ip().is_loopback() {
            vec![
                format!("127.0.0.1:{port}"),
                format!("localhost:{port}"),
                format!("[::1]:{port}"),
            ]
        } else {
            let mut hosts = vec![addr.to_string()];
            if let Ok(extra) = std::env::var("THETUSTRAT_ALLOWED_HOSTS") {
                hosts.extend(
                    extra
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
            hosts
        };
        allowed_hosts.sort();
        allowed_hosts.dedup();
        Self {
            home,
            config,
            token,
            allowed_hosts: allowed_hosts.into(),
            build_slots: Arc::new(Semaphore::new(2)),
        }
    }
}

pub fn router(state: AppState) -> Router {
    let mcp_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(state.allowed_hosts.iter().cloned());
    let slots = state.build_slots.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(FatratMcpServer::with_slots(slots.clone())),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );
    let protected = Router::new()
        .route("/v1/payload", post(generate))
        .route("/v1/apk", post(build_apk))
        .route_layer(middleware::from_fn_with_state(state.clone(), limit_builds))
        .route("/v1/payloads", get(payloads))
        .route("/v1/doctor", get(doctor_route))
        .route("/v1/iocs", get(iocs_route))
        .route("/v1/listener", post(create_listener))
        .route("/v1/post", post(post_script))
        .nest_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(state.clone(), gate));
    Router::new()
        .route("/health", get(health))
        .merge(protected)
        .with_state(state)
}

async fn limit_builds(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let Ok(_permit) = state.build_slots.try_acquire() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"code": "busy"})),
        )
            .into_response();
    };
    next.run(request).await
}

fn token_matches(given: &[u8], expected: &[u8]) -> bool {
    // Constant-time without another crate: both sides become a fixed 32-byte digest,
    // so there is no length short-circuit and no content-dependent early exit.
    let given = Sha256::digest(given);
    let expected = Sha256::digest(expected);
    given
        .iter()
        .zip(expected.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn token_match_is_exact_and_has_no_length_shortcut() {
        assert!(super::token_matches(b"secret", b"secret"));
        assert!(super::token_matches(b"", b""));
        assert!(!super::token_matches(b"secret", b"secreX"));
        assert!(!super::token_matches(b"secret", b"secre"));
        assert!(!super::token_matches(b"secret", b"secret2"));
        assert!(!super::token_matches(b"", b"secret"));
        assert!(!super::token_matches(b"secret", b""));
    }
}

async fn gate(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let headers = request.headers();
    let mut hosts = headers.get_all(header::HOST).iter();
    let authority = request.uri().authority();
    let allowed = |host: &str| {
        state
            .allowed_hosts
            .iter()
            .any(|item| item.eq_ignore_ascii_case(host))
    };
    let host_ok = match hosts.next() {
        Some(host) => host.to_str().is_ok_and(allowed),
        None => authority.is_some(),
    };
    if !host_ok || hosts.next().is_some() || authority.is_some_and(|a| !allowed(a.as_str())) {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let authorized = match &state.token {
        Some(token) => headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|given| token_matches(given.as_bytes(), token.as_bytes())),
        None => true,
    };
    if !authorized {
        return ApiError(FatratError::Spec {
            field: "/authorization".into(),
            value: String::new(),
            reason: "missing or wrong bearer token (THETUSTRAT_HTTP_TOKEN)".into(),
        })
        .into_response_with(StatusCode::UNAUTHORIZED);
    }
    next.run(request).await
}

struct ApiError(FatratError);

/// Same `spec` JSON contract for a rejected body as for a rejected parameter: without this,
/// axum answers a `Json` rejection with plain text and a 422.
fn parse_body<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    input.map(|Json(value)| value).map_err(|rejection| {
        ApiError(FatratError::Spec {
            field: "/body".into(),
            value: String::new(),
            reason: rejection.body_text(),
        })
    })
}

impl ApiError {
    fn into_response_with(self, status: StatusCode) -> Response {
        (status, Json(self.0.to_json())).into_response()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self.0.code() {
            "spec" | "missing_tool" => StatusCode::BAD_REQUEST,
            "timeout" => StatusCode::GATEWAY_TIMEOUT,
            "busy" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        self.into_response_with(status)
    }
}

impl From<FatratError> for ApiError {
    fn from(err: FatratError) -> Self {
        Self(err)
    }
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true, "name": "thetustrat", "version": env!("CARGO_PKG_VERSION") }))
}

async fn payloads() -> Json<Value> {
    let rows: Vec<Value> = RouteId::ALL
        .iter()
        .map(|route| {
            let table = route.table();
            json!({
                "route": table.id,
                "payload": table.payload,
                "arch": table.arch,
                "format": table.format,
                "kind": table.kind,
            })
        })
        .collect();
    Json(json!(rows))
}

#[derive(Deserialize)]
struct IocsQuery {
    /// Preset name; omit to list the presets this build knows about
    preset: Option<String>,
}

/// Read-only indicator surface, same as the `thetustrat iocs` command.
async fn iocs_route(Query(params): Query<IocsQuery>) -> Result<Json<Value>, ApiError> {
    let Some(name) = params.preset else {
        return Ok(Json(json!({ "presets": crate::iocs::presets() })));
    };
    let set = crate::iocs::preset(&name)?;
    Ok(Json(
        serde_json::to_value(set).map_err(|e| FatratError::Tool(e.to_string()))?,
    ))
}

async fn doctor_route(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let ctx = state.run_ctx()?;
    let report = doctor::check(&ctx, tools::all()).await;
    Ok(Json(serde_json::to_value(report).map_err(|e| {
        FatratError::Tool(format!("serializing doctor report: {e}"))
    })?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerateParams {
    route: RouteId,
    lhost: Lhost,
    lport: u16,
    #[serde(default)]
    encoder: Option<crate::spec::Encoder>,
    #[serde(default)]
    out: Option<String>,
}

async fn generate(
    State(state): State<AppState>,
    params: Result<Json<GenerateParams>, JsonRejection>,
) -> Result<Json<Artifact>, ApiError> {
    let params = parse_body(params)?;
    let ctx = state.run_ctx()?;
    let spec = PayloadSpec {
        route: params.route,
        lhost: params.lhost,
        lport: params.lport,
        encoder: params.encoder,
        out: params.out,
        injection: None,
        profile: None,
    };
    Ok(Json(msfvenom::generate(&ctx, &spec, false).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenerParams {
    route: RouteId,
    lhost: Lhost,
    lport: u16,
    name: String,
}

async fn create_listener(
    State(state): State<AppState>,
    params: Result<Json<ListenerParams>, JsonRejection>,
) -> Result<Json<Artifact>, ApiError> {
    let params = parse_body(params)?;
    let ctx = state.run_ctx()?;
    let spec = ListenerSpec::new(params.route, params.lhost, params.lport, false);
    Ok(Json(listener::write_rc(&ctx, &spec, &params.name)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostParams {
    script: PostScript,
    #[serde(default)]
    session: Option<u32>,
    #[serde(default)]
    lhost: Option<Lhost>,
    #[serde(default)]
    lport: Option<u16>,
    #[serde(default)]
    rhosts: Option<std::net::IpAddr>,
}

async fn post_script(
    State(state): State<AppState>,
    params: Result<Json<PostParams>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let params = parse_body(params)?;
    let ctx = state.run_ctx()?;
    let opts = PostOptions {
        session: params.session,
        lhost: params.lhost,
        lport: params.lport,
        rhosts: params.rhosts,
    };
    let rc = post::render(params.script, &opts)?;
    let artifact = post::write_rc(&ctx, params.script, &opts, None)?;
    Ok(Json(json!({ "artifact": artifact, "rc": rc })))
}

/// Shared with the MCP layer: builds the carrier APK from environment-held passwords.
pub fn keystore_from_env(
    path: std::path::PathBuf,
    alias: String,
    store_pass_env: &str,
    key_pass_env: Option<&str>,
) -> Result<KeystoreRef, FatratError> {
    let store_pass = crate::secret::env_secret(store_pass_env)?;
    let key_pass = match key_pass_env {
        Some(env) => crate::secret::env_secret(env)?,
        None => store_pass.clone(),
    };
    Ok(KeystoreRef {
        path,
        alias,
        store_pass,
        key_pass,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApkParams {
    lhost: Lhost,
    lport: u16,
    #[serde(default)]
    out: Option<String>,
    keystore: std::path::PathBuf,
    ks_alias: String,
    #[serde(default = "default_pass_env")]
    store_pass_env: String,
    #[serde(default)]
    key_pass_env: Option<String>,
}

fn default_pass_env() -> String {
    "THETUSTRAT_KEYSTORE_PASS".into()
}

async fn build_apk(
    State(state): State<AppState>,
    params: Result<Json<ApkParams>, JsonRejection>,
) -> Result<Json<Artifact>, ApiError> {
    let params = parse_body(params)?;
    let keystore = keystore_from_env(
        params.keystore,
        params.ks_alias,
        &params.store_pass_env,
        params.key_pass_env.as_deref(),
    )?;
    let spec = PayloadSpec {
        route: RouteId::AndroidApkRaw,
        lhost: params.lhost,
        lport: params.lport,
        encoder: None,
        out: params.out,
        injection: None,
        profile: None,
    };
    let ctx = state.run_ctx()?;
    Ok(Json(
        apk::build_carrier(&ctx, &spec, Via::Flutter, keystore).await?,
    ))
}
