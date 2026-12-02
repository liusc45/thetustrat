#![cfg(feature = "http")]

mod common;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use common::home;
use thetustrat::config::Config;
use thetustrat::http::{router, AppState};

fn state(token: Option<&str>) -> (AppState, common::Home) {
    let home = home();
    let config = Config::load(&home.path).unwrap();
    (
        AppState::new(
            home.path.clone(),
            config,
            token.map(str::to_owned),
            "127.0.0.1:8787".parse().unwrap(),
        ),
        home,
    )
}

fn app(token: Option<&str>) -> (Router, common::Home) {
    let (state, home) = state(token);
    (router(state), home)
}

async fn call(app: Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn get(path: &str) -> Request<Body> {
    Request::get(path)
        .header(header::HOST, "localhost:8787")
        .body(Body::empty())
        .unwrap()
}

fn post(path: &str, value: Value) -> Request<Body> {
    Request::post(path)
        .header(header::HOST, "localhost:8787")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

#[tokio::test]
async fn health_is_public_information() {
    let (app, _home) = app(None);
    let (status, body) = call(app, get("/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["name"], "thetustrat");
}

#[tokio::test]
async fn token_guards_api_routes_but_health_stays_public() {
    let (app, _home) = app(Some("secret"));
    assert_eq!(call(app.clone(), get("/health")).await.0, StatusCode::OK);
    assert_eq!(
        call(app.clone(), get("/v1/payloads")).await.0,
        StatusCode::UNAUTHORIZED
    );

    let authorized = Request::get("/v1/payloads")
        .header(header::HOST, "localhost:8787")
        .header(header::AUTHORIZATION, "Bearer secret")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(app, authorized).await.0, StatusCode::OK);
}

#[tokio::test]
async fn payloads_mirror_the_route_table() {
    let (app, _home) = app(None);
    let (status, body) = call(app, get("/v1/payloads")).await;
    assert_eq!(status, StatusCode::OK);
    let routes: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["route"].as_str().unwrap())
        .collect();
    assert_eq!(routes.len(), thetustrat::spec::RouteId::ALL.len());
    assert!(routes.contains(&"windows_x64_exe") && routes.contains(&"cmd_py"));
}

#[tokio::test]
async fn unknown_fields_are_rejected() {
    let (app, _home) = app(None);
    let (status, _) = call(
        app,
        post(
            "/v1/payload",
            json!({"route": "web_php", "lhost": "h.example", "lport": 80, "extra_args": "-x"}),
        ),
    )
    .await;
    assert!(matches!(
        status,
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
    ));
}

#[tokio::test]
async fn listener_is_written_not_launched() {
    let (app, home) = app(None);
    let (status, body) = call(
        app,
        post(
            "/v1/listener",
            json!({"route": "web_php", "lhost": "10.0.0.5", "lport": 8080, "name": "api"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rc = std::fs::read_to_string(body["path"].as_str().unwrap()).unwrap();
    assert!(rc.contains("set LHOST 10.0.0.5\n") && rc.contains("set LPORT 8080\n"));
    assert!(
        !home.bin.exists(),
        "msfconsole must never be spawned from HTTP"
    );
}

#[tokio::test]
async fn post_script_validates_before_writing() {
    let (app, _home) = app(None);
    let (status, body) = call(
        app.clone(),
        post("/v1/post", json!({"script": "privesc", "session": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["rc"]
        .as_str()
        .unwrap()
        .contains("SESSION=2 Verbose=true"));

    let (status, body) = call(app, post("/v1/post", json!({"script": "persist-bits"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "spec");
    assert!(body["reason"].as_str().unwrap().contains("--lhost"));
}

#[tokio::test]
async fn generate_runs_the_stub_and_returns_the_verified_artifact() {
    let (app, home) = app(None);
    let blob = common::pe_blob(&home);
    home.stub(&format!(
        "while [ $# -gt 0 ]; do if [ \"$1\" = \"-o\" ]; then shift; /bin/cp {} \"$1\"; fi; shift; done",
        blob.display()
    ));
    let (status, body) = call(
        app,
        post(
            "/v1/payload",
            json!({"route": "windows_x64_exe", "lhost": "10.0.0.5", "lport": 4444, "out": "shell.exe"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        body["sha256"],
        common::sha256(&std::fs::read(&blob).unwrap())
    );
    assert!(body["path"].as_str().unwrap().ends_with("shell.exe"));
}

#[tokio::test]
async fn rejects_unlisted_hosts_before_authentication() {
    let (app, _home) = app(Some("secret"));
    for path in ["/v1/doctor", "/v1/payload", "/v1/apk", "/mcp"] {
        for host in [None, Some("untrusted.example:8787"), Some("localhost:80")] {
            let mut request = Request::post(path);
            if let Some(host) = host {
                request = request.header(header::HOST, host);
            }
            assert_eq!(
                call(app.clone(), request.body(Body::empty()).unwrap())
                    .await
                    .0,
                StatusCode::MISDIRECTED_REQUEST,
                "{path} {host:?}"
            );
        }
    }
    for token in ["secreX", "Xecret", "short"] {
        let mut request = get("/v1/payloads");
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        assert_eq!(call(app.clone(), request).await.0, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn an_injected_lhost_is_a_structured_spec_error() {
    let (app, _home) = app(None);
    let (status, body) = call(
        app,
        post(
            "/v1/post",
            json!({"script": "persist-bits", "lhost": "10.0.0.5\n!id", "lport": 4444}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "spec", "{body}");
    assert!(
        body["reason"].as_str().unwrap().contains("RFC 1123"),
        "{body}"
    );
}

#[tokio::test]
async fn exhausted_build_slots_return_busy_for_both_routes() {
    let (state, _home) = state(None);
    let slots = state.build_slots.clone();
    let _permits = slots.try_acquire_many(2).unwrap();
    let app = router(state);
    for path in ["/v1/payload", "/v1/apk"] {
        let (status, body) = call(app.clone(), post(path, json!({}))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, json!({"code": "busy"}));
    }
    assert_eq!(call(app, get("/health")).await.0, StatusCode::OK);
}

#[tokio::test]
async fn iocs_route_mirrors_the_cli() {
    let (app, _home) = app(None);
    let (status, body) = call(app.clone(), get("/v1/iocs")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["presets"][0], "mirai");

    let (status, body) = call(app.clone(), get("/v1/iocs?preset=mirai")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["table_key"], "0xDEADBEEF");
    assert_eq!(body["effective_xor_byte"], "0x22");

    let (status, body) = call(app, get("/v1/iocs?preset=nope")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "spec");
    assert_eq!(body["field"], "/preset");
}
