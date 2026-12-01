//! Axum front end: MCP over Streamable HTTP at `/mcp` plus a JSON mirror of the
//! same core under `/v1`. Same guardrails as the stdio server — it never runs
//! what it generates. Binds to loopback unless `THETUSTRAT_HTTP_TOKEN` is set.

use std::{net::SocketAddr, sync::Arc};

use axum::{
    extract::State,
    http::{header, HeaderMap, Request, StatusCode},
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

use crate::apk::{self, KeystoreRef, Via};
use crate::config::{self, RunContext};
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
    pub ctx: Arc<RunContext>,
    pub token: Option<String>,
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
    let ctx = RunContext::new(&home, &config::Config::load(&home)?)?;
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
    let app = router(
        AppState {
            ctx: Arc::new(ctx),
            token,
        },
        addr,
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| FatratError::Tool(format!("http server: {e}")))
}

pub fn router(state: AppState, addr: SocketAddr) -> Router {
    // Host allowlist is the DNS-rebinding guard of the Streamable HTTP transport.
    let port = addr.port();
    let allowed_hosts = if addr.ip().is_loopback() {
        vec![
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ]
    } else {
        vec![addr.to_string()]
    };
    // The config is `#[non_exhaustive]`, so it is built through Default and mutated field by field.
    let mut mcp_config = StreamableHttpServerConfig::default();
    mcp_config.allowed_hosts = allowed_hosts;
    let mcp = StreamableHttpService::new(
        || Ok(FatratMcpServer::new()),
        Arc::new(LocalSessionManager::default()),
        mcp_config,
    );
    Router::new()
        .route("/health", get(health))
        .route("/v1/payloads", get(payloads))
        .route("/v1/doctor", get(doctor_route))
        .route("/v1/payload", post(generate))
        .route("/v1/listener", post(create_listener))
        .route("/v1/post", post(post_script))
        .route("/v1/apk", post(build_apk))
        .nest_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state)
}

// Loopback-only binds are enforced in `serve`; the peer check here only matters with a token.
async fn gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let authorized = match &state.token {
        Some(token) => headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|given| given == token),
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

impl ApiError {
    fn into_response_with(self, status: StatusCode) -> Response {
        (status, Json(self.0.to_json())).into_response()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.into_response_with(StatusCode::BAD_REQUEST)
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

async fn doctor_route(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let report = doctor::check(&state.ctx, tools::all()).await;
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
    Json(params): Json<GenerateParams>,
) -> Result<Json<Artifact>, ApiError> {
    let spec = PayloadSpec {
        route: params.route,
        lhost: params.lhost,
        lport: params.lport,
        encoder: params.encoder,
        out: params.out,
    };
    Ok(Json(msfvenom::generate(&state.ctx, &spec, false).await?))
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
    Json(params): Json<ListenerParams>,
) -> Result<Json<Artifact>, ApiError> {
    let spec = ListenerSpec::new(params.route, params.lhost, params.lport, false);
    Ok(Json(listener::write_rc(&state.ctx, &spec, &params.name)?))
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
    Json(params): Json<PostParams>,
) -> Result<Json<Value>, ApiError> {
    let opts = PostOptions {
        session: params.session,
        lhost: params.lhost,
        lport: params.lport,
        rhosts: params.rhosts,
    };
    let rc = post::render(params.script, &opts)?;
    let artifact = post::write_rc(&state.ctx, params.script, &opts, None)?;
    Ok(Json(json!({ "artifact": artifact, "rc": rc })))
}

/// Shared with the MCP layer: builds the carrier APK from environment-held passwords.
pub fn keystore_from_env(
    path: std::path::PathBuf,
    alias: String,
    store_pass_env: &str,
    key_pass_env: Option<&str>,
) -> Result<KeystoreRef, FatratError> {
    let read = |env: &str| {
        std::env::var(env).map_err(|_| FatratError::Spec {
            field: "/password_env".into(),
            value: env.into(),
            reason: "environment variable is not set; passwords never travel in parameters".into(),
        })
    };
    let store_pass = read(store_pass_env)?;
    let key_pass = match key_pass_env {
        Some(env) => read(env)?,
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
    Json(params): Json<ApkParams>,
) -> Result<Json<Artifact>, ApiError> {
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
    };
    Ok(Json(
        apk::build_carrier(&state.ctx, &spec, Via::Flutter, keystore).await?,
    ))
}
